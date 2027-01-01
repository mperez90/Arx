"""Arx · response · blocking: los bloqueos: registro, caducidad, retención, permanentes, decisiones, deshacer y el freno (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import ipaddress
import os
import re
import signal
import threading
import time
import zlib
from datetime import datetime, timedelta, timezone

from arx import config, i18n, obstime, runcmd, statefile
from arx.i18n import N_, tr
from arx.modules import vitals
from arx.modules.response import _base, accounts_lock, actors, actuators, confinement, decide, findings_store, freezer, intents, netmem, nft, policy, quarantine, tier2
from arx.statelock import serialized


# ── bloqueos activos con auto-expiración (Tier 1 reversible) ──────────────────
# 05-B R2b: los ficheros de respuesta se leen y se escriben por su entrada del registro (arx.statefile)
BLOCKS_FILE = statefile.lookup("active_blocks.json")
PERMANENT_FILE = statefile.lookup("blocks-permanent.json")
ACTIONS_FILE = statefile.lookup("tier1_actions.json")
ACTIONS_OF_FILE = statefile.lookup("tier1_actions-{}.json")   # las de un presupuesto propio (OWN_BUDGET)


def _blocks_path():
    return BLOCKS_FILE.path()


# Revisión 0.1.2, 03-H7 / 04-M2: active_blocks.json, pending_tier2.json y findings.json (y los contadores del freno y
# de la reincidencia) se cambian SIEMPRE leyendo y escribiendo dentro del cerrojo de estado (`config.locked()`, un
# `flock` entre procesos, reentrante por hilo desde robustez). Antes `register_block`, la intención de un bloqueo de
# cuenta, `_add_pending`, el freno y lo que guardaba `intrusion.contain` leían y escribían sin él: a la vez que un
# `arx unblock` (con cerrojo, otro proceso) se perdía una de las dos escrituras (comprobado con dos procesos: de 40
# bloqueos nuevos quedaban 17 y volvían los levantados). Una cuenta quedaba cerrada por `usermod` sin registro y
# `arx unlock` decía «no había»; un C2 quedaba en el kernel sin registro. Las funciones que cambian estos ficheros
# toman el cerrojo ellas mismas; las de guardar también (por si alguien las llama sueltas), y una prueba estructural
# (tests/test_0112_estado_locks.py) exige que cada escritura relea dentro de su `with config.locked()`.
# Sin «compare-and-swap» por firma: todos los escritores de Arx (servicio, CLI, Telegram, consola) toman el mismo
# `flock`, así que no le quedaría nada que detectar; y para un escritor ajeno (alguien editando el JSON a mano) no
# hay una fusión correcta que hacer.
def _load_blocks() -> list[dict]:
    return BLOCKS_FILE.read([])


def _save_blocks(blocks: list[dict]) -> None:
    with config.locked():
        BLOCKS_FILE.write(blocks, soft=True)
        if (memo := getattr(decide._decision, "blocks", None)) is not None:
            memo[:] = list(blocks)   # lo que lee el resto de esta decisión es lo que se acaba de guardar
            decide._decision.blocks_read = True


# M2 (revisión de la pista de respuesta): con miles de bloqueos activos, cada bloqueo nuevo releía la lista entera
# varias veces (¿ya contenido?, ¿esa IP ya estaba bloqueada?, ¿cuántos verificados hay?). Dentro de una decisión
# (response.handle) las consultas de solo lectura usan UNA lectura, que se pone al día con lo que la propia decisión
# guarda; quien cambia la lista la sigue leyendo y guardando bajo el cerrojo. Y hay techo: VERIFIED_ACTIVE_MAX.
def _blocks_for_reading() -> list[dict]:
    memo = getattr(decide._decision, "blocks", None)
    if memo is None:
        return _load_blocks()
    if not getattr(decide._decision, "blocks_read", False):
        memo[:] = _load_blocks()
        decide._decision.blocks_read = True
    return memo


def _evictable(b: dict) -> bool:
    """N1 (revisión acotada de la pista de respuesta): lo único que cuenta para el techo y se puede soltar antes de
    tiempo es el bloqueo /32 que Arx puso solo por volumen, con prueba verificada (lo marca netmem._net_block con su
    fuerza: `evict`). Nunca lo que decidió una persona, la IA o Tier 2, el origen de una intrusión, una contraseña
    adivinada, una vacuna ni lo no verificado: no llevan la marca."""
    rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
    return isinstance(b.get("evict"), int) and rv.get("tool") in ("nft_ip", "ufw_ip") and bool(b.get("expires_at")) \
        and not b.get("origin_of") and not b.get("decision")


def proof_strength(finding: dict | None) -> int:
    """Lo que pesa la prueba de una fuerza bruta automática. R1 (revisión de la pista de respuesta): que no se infle
    barato: los fallos cuentan por órdenes de magnitud (doblarlos suma uno) y los nombres de cuenta que no existen,
    hasta unos pocos. Para pesar más que un atacante corriente hace falta un volumen que solo se consigue haciendo de
    verdad lo que la prueba dice, y aun así nada que ya esté se suelta por uno igual de fuerte."""
    t = (finding or {}).get("target") if isinstance((finding or {}).get("target"), dict) else {}
    try:
        fails = max(0, int(t.get("fails") or 0))
    except (TypeError, ValueError):
        fails = 0
    return fails.bit_length() + min(len(t.get("invalid_users") or []), STRENGTH_INVALID_MAX)


STRENGTH_INVALID_MAX = 4


def make_room(now=None, strength: int = 0) -> bool:
    """M2/N1: ¿cabe un bloqueo automático más de esta fuerza? Por debajo del techo (VERIFIED_ACTIVE_MAX bloqueos
    automáticos activos), sí. Con el techo lleno, se suelta el de prueba más débil (y de los igual de débiles, el que antes
    caduca) solo si es más débil que el nuevo; si todos pesan lo mismo o más, no cabe (quien llama lo agrega a su red o
    lo deja esperando): nunca se suelta uno que pese más."""
    seen = _blocks_for_reading()
    if len(seen) < _base.VERIFIED_ACTIVE_MAX or sum(1 for b in seen if _evictable(b)) < _base.VERIFIED_ACTIVE_MAX:
        return True
    with config.locked():
        blocks = _load_blocks()
        cand = sorted((b for b in blocks if _evictable(b)), key=lambda b: (b["evict"], str(b.get("expires_at"))))
        if len(cand) < _base.VERIFIED_ACTIVE_MAX:
            return True
        gone = [b for b in cand[:len(cand) - _base.VERIFIED_ACTIVE_MAX + 1] if b["evict"] < strength]
        if len(gone) < len(cand) - _base.VERIFIED_ACTIVE_MAX + 1:
            return False
        ids = {id(b) for b in gone}
        rest = [b for b in blocks if id(b) not in ids]
        _save_blocks(rest)
        kept = {repr(x.get("revert")) for x in rest}
    for i, b in enumerate(gone):
        done = actuators._apply_revert(b.get("revert")) if _base._is_linux_root() and repr(b.get("revert")) not in kept \
            else None
        if i < 20:
            _base.record({"kind": "block_expired", "detail": b.get("detail"), "reverted": done, "early": "room"})
    if len(gone) > 20:
        _base.record({"kind": "block_expired", "detail": tr("{n} more blocks released early to stay within {max}",
                                                            n=len(gone) - 20, max=_base.VERIFIED_ACTIVE_MAX),
                      "early": "room"})
    return True


def _reverted_by_you(finding: dict) -> dict | None:
    """E5: ¿revertiste tú este mismo comportamiento (misma huella, gravedad no mayor)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    if finding.get("kind") == "actor_frozen":   # lo de un actor entero se recuerda por lo que lo causó (actors)
        return None
    try:
        return decisions.still_reverted(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._reverted_by_you", _err)
        return None


def _learned_exception(finding: dict) -> dict | None:
    """E6: ¿dijiste tú que este mismo comportamiento es normal (misma huella, gravedad no mayor, sin caducar)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    if finding.get("kind") in decisions.NEVER_LEARN:
        return None
    try:
        return decisions.learned(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._learned_exception", _err)
        return None


def _bfp(finding: dict) -> str | None:
    from arx.ai import fingerprint as bfp
    try:
        return bfp.of(finding)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._bfp", _err)
        return None


def reverted_kinds(blocks: list[dict], by: str = "operator") -> dict:
    """De qué tipos era lo que deshizo una persona, uno por hallazgo, para contarlo por tipo (metrics.by_kind). Lo que
    suelta el propio operador IA no cuenta: es él quien se corrige, no tú."""
    if by == "ai":
        return {}
    each = {str(m.get("fp") or m.get("detail")): m["kind"] for b in blocks for m in [b, *(b.get("also") or [])] if m.get("kind")}
    return {"finding_kinds": sorted(each.values())} if each else {}


def _note_reverted(blocks: list[dict], by: str) -> None:
    """E5: lo levantado por una persona queda en la memoria de decisiones, por su huella de comportamiento. Lo que
    suelta el propio operador IA no es una decisión tuya: no se anota. De lo que reúne una contención (`also`, la de un
    actor) no has dicho nada, cosa a cosa: se recuerda un día y aparte (decisions.record_released)."""
    from arx.ai import corpus, decisions
    from arx.modules import riskbook
    if by == "ai":
        return
    if also := [{"who": b.get("actor"), **m} for b in blocks for m in b.get("also") or []]:
        decisions.record_released(also, by)
    seen = set()
    for b in blocks:
        if b.get("actor"):
            continue
        try:   # 0.1.3 (B48): what a person lifted is not a step of anybody's story
            riskbook.forget(str(b.get("fp") or ""), by)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("response._note_reverted", _err)
        h = b.get("bfp")
        if h and h not in seen:
            seen.add(h)
            decisions.record_reverted(h, by, detail=b.get("detail"), kind=b.get("kind"), sev=b.get("sev"))
            try:  # lo que el operador propuso o hizo contra este comportamiento era un falso positivo
                corpus.label_by_behavior(h, "fp", by=by)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("response._note_reverted", _err)
                pass


def register_block(finding: dict, revert: dict, ttl_min: int | None = _base.DEFAULT_TTL_MIN, now=None,
                   decision: str | None = None, group: str | None = None, replaces: str | None = None) -> None:
    """`decision`="pending": un bloqueo sin plazo que espera a una persona (mantener, permanente, levantar); `group`
    junta los de una misma intrusión para decidirlos de una vez (botones del aviso). `replaces`: la intención anotada
    antes de actuar (_intend_block), que este registro sustituye."""
    now = now or decide._decision_now() or _base._now()
    rec = _block_record(finding, revert, ttl_min, now, decision, group)
    with config.locked():   # 03-H7: leer y escribir dentro, o un `arx unblock` a la vez se lo come
        blocks = _load_blocks()
        if replaces:
            blocks = [b for b in blocks if b.get("intent") != replaces]
        blocks.append(rec)
        _save_blocks(blocks)
    where = (rec["fp"], intents._tool_of(revert))
    if replaces:
        intents._retire([replaces], where)   # la intención es un fichero suelto (revisión E/F)
    if (st := intents._stopped_of(revert)):
        intents.drop_stop_intents(st, where)    # lo que un vigía paró en caliente ya está registrado


def _obs_for(dt) -> dict | None:
    """La marca de tiempo observado de una hora de pared `dt` (04-M7: el plazo, además, en tiempo observado)."""
    if dt is None:
        return None
    t = dt.timestamp() if isinstance(dt, datetime) else float(dt)
    try:
        return obstime.mark_at(t)
    except Exception as _err:  # noqa: BLE001 - sin tiempo observado, la pared de siempre
        vitals.swallowed("response._obs_for", _err)
        return None


def _block_record(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                  group: str | None) -> dict:
    rec = _block_record_wall(finding, revert, ttl_min, now, decision, group)
    for k, mk in (("expires_at", "exp_o"), ("native_until", "nat_o")):
        if rec.get(k) and (m := _obs_for(_base._parse_dt(rec[k]))) is not None:
            rec[mk] = m
    return rec


def _block_record_wall(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                       group: str | None) -> dict:
    return (
        {
            **({"decision": decision} if decision in _base.BLOCK_DECISIONS else {}),
            **({"group": str(group)[:80]} if group else {}),
            "fp": policy.fingerprint(finding),
            **({"bfp": h} if (h := _bfp(finding)) else {}),
            **({"kind": finding["kind"]} if finding.get("kind") else {}),
            **({"sev": finding["sev"]} if finding.get("sev") else {}),
            "detail": finding.get("detail"),
            "revert": revert,
            **({"hold": True, "fp_key": finding.get("fp_key")} if policy._hold_worthy(finding, revert) else {}),
            **({"origin_of": finding["origin_of"]} if finding.get("origin_of") else {}),
            **({"by_person": True} if finding.get("by_person") else {}),
            # N1: de dónde viene: solo lo automático por volumen y verificado lleva su fuerza (y solo eso se desaloja)
            **({"evict": int(finding["evictable"])} if isinstance(finding.get("evictable"), int)
               and not isinstance(finding.get("evictable"), bool) else {}),
            # la causa viaja con el bloqueo: levantarlo no depende de que su hallazgo siga en findings.json (piloto B)
            **({"cause": {"set": finding["set"], "item": str(finding["item"])}}
               if finding.get("set") and finding.get("item") is not None else {}),
            "applied_at": _base._iso(now),
            "applied_t": now.timestamp(),
            "expires_at": None if ttl_min is None else _base._iso(now + timedelta(minutes=ttl_min)),
            # 03-H5: hasta cuándo lo guarda el kernel por su cuenta (Arx lo renueva mientras siga vigente)
            **({"native_until": _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))}
               if ttl_min is None and (act := actuators.of(revert)) is not None and act.renewable else {}),
        }
    )


def _is_account_lock(block: dict) -> bool:
    revert = block.get("revert")
    return isinstance(revert, dict) and revert.get("tool") == "usermod"


def _holds_until_human(block: dict) -> bool:
    """No caduca: lo levanta una persona, nunca el reloj. Un bloqueo de cuenta (`arx unlock`), un
    confinamiento (`arx accept`): este no para el programa, así que no hay prisa por soltarlo. Y lo que una
    intrusión confirmada dejó bloqueado sin plazo (su C2, su origen): a los 7 días volverían (decisión de Mauricio,
    2026-12-10), así que espera a que alguien lo mantenga, lo haga permanente o lo levante.
    Se decide por el tipo y no por la fecha: la v0.0.2 registró los de cuenta con caducidad."""
    revert = block.get("revert")
    return (_is_account_lock(block) or (isinstance(revert, dict) and revert.get("tool") == "confine")
            or block.get("decision") in _base.BLOCK_DECISIONS)


def _until(block: dict) -> str:
    if _holds_until_human(block) or (block.get("held_at") and not block.get("expires_at")):
        return tr("until you decide")
    return tr("until {v} UTC", v=str(block.get('expires_at'))[11:16])


# ── saltos del reloj de pared (revisión 0.1.2, 04-M7; revisión independiente B, A, C, R y 7c) ───────────────────
# Los plazos de Arx que deben sobrevivir a un reinicio (cuándo vence un bloqueo, cuándo renovar el plazo largo en el
# kernel, la hora del freno, de la reincidencia y lo visto de cada hallazgo) se guardan con la hora de PARED (la leen la
# CLI y las pruebas) y además con una marca de TIEMPO OBSERVADO (`arx.obstime`: CLOCK_BOOTTIME acumulado entre
# arranques; no la mueve ningún salto de la pared). En cada vuelta del guardián, `note_clock` vuelve a calcular la pared
# de cada plazo desde su marca y la reescribe si se ha ido (idempotente: da igual el tamaño del salto, si llega troceado
# o si dos procesos lo hacen a la vez). Así:
#   · NTP adelanta dos días: los bloqueos no vencen todos a la vez; atrás: no duran de más;
#   · arrancar sin RTC (la pared meses atrás) y sincronizar después: lo de antes del reinicio sigue con lo que le quedaba
#     de tiempo observado, y lo creado con el reloj mal se corrige al sincronizar (no se «desplaza todo»);
#   · tras un reinicio el plazo continúa desde lo observado antes (el tiempo apagado no cuenta: un bloqueo dura lo
#     decidido de tiempo encendido; a favor de la contención).
# Un plazo de antes de este mecanismo (sin marca) se ancla solo con el reloj sincronizado y por encima del suelo
# (obstime.trustworthy_wall). Si la pared se va más de 5 min de lo observado (acumulado en el arranque), se dice
# (`clock_jump`). Lo que vive en memoria de un proceso va por el monotónico.
REANCHOR_TOLERANCE_S = 2.0


def _implied(m, n, wall: float) -> float | None:
    """La pared que corresponde ahora a la marca `m` (n = obstime.now()), o None si no es de esta época."""
    if not isinstance(m, dict) or n is None or m.get("e") != n[0] or not isinstance(m.get("o"), (int, float)):
        return None
    return wall - (n[1] - float(m["o"]))


def _reanchor_iso(e: dict, key: str, mkey: str, n, wall: float, trust: bool) -> bool:
    """Reescribe `e[key]` (ISO) desde su marca `e[mkey]`; sin marca de esta época, la crea si la pared es de fiar."""
    cur = _base._parse_dt(e.get(key))
    if cur is None:
        return False
    implied = _implied(e.get(mkey), n, wall)
    if implied is None:
        if trust and n is not None:
            e[mkey] = {"e": n[0], "o": round(n[1] + (cur.timestamp() - wall), 3)}
            return True
        return False
    if abs(implied - cur.timestamp()) <= REANCHOR_TOLERANCE_S:
        return False
    e[key] = _base._iso(datetime.fromtimestamp(implied, timezone.utc))
    return True


_clock_noted = [None]   # monotónico de la última vez que este proceso reancló
# Reanclar solo cambia algo si la pared se movió respecto de lo observado, si pasa a ser de fiar o si el fichero es otro:
# mientras nada de eso cambia no se vuelve a leer, y cada uno se repasa entero cada CLOCK_WHOLE_S.
CLOCK_WHOLE_S = 300.0
CLOCK_STEP_S = 0.5      # lo que puede moverse la pared sin releer: con ello no se llega a la tolerancia de arriba
_reanchored: dict[str, tuple] = {}   # ruta → (monotónico del repaso, época, de fiar, pared - observado, firma)


def _clock_moved(path, n, wall: float, trust: bool, sig) -> bool:
    """¿Hay que volver a leer ese fichero para reanclarlo? Sin poder saberlo, sí."""
    was, now = _reanchored.get(str(path)), time.monotonic()
    return (was is None or sig is None or not 0 <= now - was[0] < CLOCK_WHOLE_S or was[1:3] != (n[0], trust)
            or abs(wall - n[1] - was[3]) >= CLOCK_STEP_S or was[4] != sig or config.has_overlay(path))


def _clock_from(path, now: float) -> float:
    """Desde cuándo cuenta CLOCK_WHOLE_S: la primera vez, cada fichero vence en su momento y no todos en el mismo
    barrido; después, desde que se leyó."""
    if str(path) in _reanchored:
        return now
    return now - CLOCK_WHOLE_S * 0.8 * (zlib.crc32(os.path.basename(str(path)).encode("utf-8", "surrogateescape")) % 1000) / 1000


def _clock_sig(path):
    """La firma del fichero, o None si no vale para compararlo (no se puede mirar, o cambió hace un instante)."""
    from arx.modules import statsig, sweepwatch
    try:
        sig = sweepwatch.files(path)
    except OSError:
        return None
    return None if statsig.racy(sig) else sig


def _reanchor_blocks(n, w: float, trust: bool) -> None:
    with config.locked():   # el mismo de `note_clock`: el cerrojo es reentrante
        blocks = _load_blocks()
        changed = False
        for b in blocks if isinstance(blocks, list) else []:
            if isinstance(b, dict):
                changed |= _reanchor_iso(b, "expires_at", "exp_o", n, w, trust)
                changed |= _reanchor_iso(b, "native_until", "nat_o", n, w, trust)
        if changed:
            _save_blocks(blocks)


def _reanchor_actions(budget: str, n, w: float, trust: bool) -> None:
    with config.locked():   # el mismo de `note_clock`: el cerrojo es reentrante
        entries = _actions_file(budget).read([], part=budget or None) or []
        moved = False
        out = []
        for e in entries if isinstance(entries, list) else []:
            e = dict(e) if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
            moved |= _reanchor_iso(e, "at", "o", n, w, trust)
            out.append(e)
        if moved:
            _actions_file(budget).write(out, soft=True, part=budget or None)


def _reanchor_strikes(n, w: float, trust: bool) -> None:
    with config.locked():   # el mismo de `note_clock`: el cerrojo es reentrante
        st = netmem.STRIKES_FILE.read({}) or {}
        moved = False
        for part in ("ip", "net"):
            for v in (st.get(part) or {}).values() if isinstance(st, dict) else ():
                if not isinstance(v, dict) or not isinstance(v.get("last"), (int, float)):
                    continue
                implied = _implied(v.get("lo"), n, w)
                if implied is None:
                    if trust:
                        v["lo"] = {"e": n[0], "o": round(n[1] + (float(v["last"]) - w), 3)}
                        moved = True
                elif abs(implied - float(v["last"])) > REANCHOR_TOLERANCE_S:
                    v["last"] = implied
                    moved = True
        if moved:
            netmem.STRIKES_FILE.write(st, soft=True)


def _reanchor_findings(n, w: float, trust: bool) -> None:
    with config.locked():   # el mismo de `note_clock`: el cerrojo es reentrante
        fst = findings_store._read_findings()
        moved = False
        for fp, e in list(fst.items()):
            if not isinstance(e, dict):
                continue
            e2 = dict(e)
            c = _reanchor_iso(e2, "last_seen", "seen_o", n, w, trust)
            c |= _reanchor_iso(e2, "gone_at", "gone_o", n, w, trust)
            if c:
                fst[fp] = e2
                moved = True
        if moved:
            findings_store._save_findings(fst)


def note_clock(wall: float | None = None) -> float | None:
    """En cada vuelta del guardián: reancla los plazos persistidos a su tiempo observado. Devuelve el desvío de la pared
    que se dijo (`clock_jump`), o None."""
    _clock_noted[0] = time.monotonic()
    w = obstime.wall_now() if wall is None else wall
    info = obstime.observe(w)
    n = obstime.now()
    if n is None:
        return None
    trust = obstime.trustworthy_wall(w)
    todo = [(_blocks_path(), _reanchor_blocks)]
    for budget in ("", *sorted(set(OWN_BUDGET.values()))):
        todo.append((_actions_path(budget), lambda *a, budget=budget: _reanchor_actions(budget, *a)))
    todo += [(netmem.STRIKES_FILE.path(), _reanchor_strikes), (findings_store._findings_path(), _reanchor_findings)]
    due = [(p, fn) for p, fn in todo if _clock_moved(p, n, w, trust, _clock_sig(p))]
    if due:
        with config.locked():   # revisión C: dentro del cerrojo (y además es idempotente)
            for path, fn in due:
                sig = _clock_sig(path)     # la de antes de leerlo: si se reescribe, la vuelta siguiente lo mira otra vez
                since = _clock_from(path, time.monotonic())
                _reanchored.pop(str(path), None)
                fn(n, w, trust)
                _reanchored[str(path)] = (since, n[0], trust, w - n[1], sig)
    if info.get("drift"):
        _base.record({"kind": "clock_jump", "sev": "med", "seconds": round(info["drift"]),
                "detail": tr("the system clock jumped by {s} s (NTP or a restored virtual machine): Arx moved its "
                             "time limits by the same amount, so no block ends early or lasts longer than "
                             "decided", s=round(info["drift"]))})
    return info.get("drift")


def expire_blocks(now=None) -> list[dict]:
    """Revierte los bloqueos Tier 1 vencidos. En Linux+root ejecuta el revert real.

    Revisión 0.1.2, 03-H15: bajo el cerrojo del estado solo se decide y se guarda; las reversiones (nft, ufw, usermod,
    SIGCONT y, la de una actualización, `apt-get`/`dnf` con hasta 1800 s) van después, fuera: con el cerrojo tomado,
    `arx unblock`, Telegram y el propio barrido esperaban media hora a que terminara un paquete. Justo antes de cada una
    se vuelve a mirar si otro bloqueo vigente comparte el elemento (pudo llegar mientras)."""
    now = now or _base._now()
    held: list[dict] = []
    resumed: list[tuple[dict, list[int]]] = []
    with config.locked():
        keep, expired = [], []
        for b in _load_blocks():
            exp = _base._parse_dt(b.get("expires_at"))
            if exp and exp <= now and not _holds_until_human(b) and b.get("hold") and _still_held(b):
                b["expires_at"], b["held_at"] = None, _base._iso(now)   # retenido: ya no caduca, decide una persona
                b.pop("exp_o", None)
                keep.append(b)
                held.append(b)
                continue
            if exp and exp <= now and not _holds_until_human(b):
                expired.append(b)   # su reversión, abajo: si otro bloqueo vigente comparte el elemento, no se toca
            elif b.get("held_at") and not exp and not (alive := _held_alive(b)):
                # lo retenido ya no existe (lo terminó una decisión, la contención de una intrusión o un reinicio):
                # no queda nada que soltar; si vuelve, nace otra vez y se juzga de nuevo
                _base.record({"kind": "hold_ended", "detail": b.get("detail")})
                for cell in (b.get("revert") or {}).get("frozen") or []:
                    freezer._drop_cell(cell)   # su celda de retención, vacía ya
                expired.append(b)
            elif b.get("held_at") and not exp and not any(h for _p, h in alive):
                # alguien con la misma cuenta lo reanudó (kill -CONT) y no estaba en el congelador: se vuelve a parar
                # (y a congelar) abajo, fuera del cerrojo
                resumed.append((b, [p for p, _h in alive]))
                keep.append(b)
            else:
                keep.append(b)
        if expired or held:
            _save_blocks(keep)
        if expired:
            st = findings_store.load_findings()
            for b in expired:  # si reaparece, ya no se re-bloquea: escala al humano
                if b.get("fp") in st:
                    st[b["fp"]]["blocked_before"] = True
            findings_store._save_findings(st)
    for b in expired:
        if "held_at" in b and not b.get("expires_at"):
            continue   # lo retenido que ya no existe: no hay reversión que hacer
        with config.locked():   # la misma IP con un bloqueo más largo (reincidente, intrusión), quizá recién puesto
            shared = repr(b.get("revert")) in {repr(x.get("revert")) for x in _load_blocks()}
        done = actuators._apply_revert(b.get("revert")) if _base._is_linux_root() and not shared else None
        _base.record({"kind": "block_expired", "detail": b.get("detail"), "reverted": done,
                **({"kept_by": "a longer block of the same element"} if shared else {})})
    for b, alive in resumed:
        rv = b.get("revert") or {}
        births = rv.get("births") or {}
        n = sum(_base._signal(p, signal.SIGSTOP, **({"birth": births[str(p)]} if str(p) in births
                                              else {"exe": str(rv.get("exe") or "")}))
                for p in alive)
        froze = _freeze_again(b)
        _base.record({"kind": "hold_reapplied", "sev": "high", "detail": b.get("detail"),
                "result": tr("someone resumed a held process: suspended again ({n} pid)", n=n)
                + (tr(" · frozen in its cgroup: a kill -CONT does not resume it") if froze else "")})
    for b in held:
        if not (b.get("revert") or {}).get("frozen"):
            _freeze_again(b)   # retenido por una versión anterior (solo SIGSTOP): al congelador
        _hold_pending(b)
    return expired


def _freeze_again(block: dict) -> bool:
    """Lo retenido de `block`, al congelador; si entra, se guarda en su registro (03-H10)."""
    rv = dict(block.get("revert") or {})
    if rv.get("tool") != "sigstop" or not freezer._freeze_held(rv):
        return False
    with config.locked():
        blocks = _load_blocks()
        for x in blocks:
            if x.get("fp") == block.get("fp") and x.get("revert") == block.get("revert"):
                x["revert"] = rv
        _save_blocks(blocks)
    block["revert"] = rv
    return True


def _held_alive(block: dict) -> list[tuple[int, bool]]:
    """(pid, ¿sigue retenido?) de los procesos de esta suspensión que siguen vivos (los mismos: por su nacimiento).
    Retenido: parado por SIGSTOP o en su cgroup de Arx congelado (03-H10).

    Verificación final (N2): un zombi sin hilos vivos ya terminó. Antes contaba como vivo y no retenido: tras
    «terminar» (o el OOM) con un padre que no lo recoge, cada barrido avisaba de que «alguien lo reanudó», abría una
    celda nueva para nada y la suya, vacía, nunca se quitaba (hold_ended no llegaba)."""
    from arx.modules import execwatch
    revert = block.get("revert") or {}
    births = revert.get("births") or {}
    out = []
    for pid in revert.get("pids") or []:
        if not isinstance(pid, int) or pid <= 1:
            continue
        st = execwatch._stat(pid)
        if not st or (str(pid) in births and st[1] != births[str(pid)]) or not freezer._live_tasks(pid):
            continue
        out.append((pid, freezer._pid_held(pid, revert)))
    return out


def _still_held(block: dict) -> bool:
    """¿Sigue ahí, retenido, alguno de los procesos de esta suspensión (el mismo: por su nacimiento)?"""
    return any(held for _pid, held in _held_alive(block))


def _hold_pending(block: dict) -> None:
    """Lo retenido se dice y queda pendiente la decisión de terminarlo (con su programa como evidencia). Con sus pids y
    su nacimiento: «terminarlo» es terminar ESOS procesos, nunca todos los de ese programa (03-H12)."""
    revert = block.get("revert") or {}
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    finding = {"kind": "processes", "sev": block.get("sev") or "high", "detail": block.get("detail"),
               "fp_key": block.get("fp_key") or f"held|{block.get('fp')}",
               "target": {"exe": revert.get("exe"), "pids": revert.get("pids") or [],
                          **({"births": births} if births else {})}}
    pid = tier2._add_pending(finding, {"action": tr("it is still there and still suspended: end it and keep its "
                                              "program as evidence")})
    _base.record({"kind": "block_held", "sev": block.get("sev"), "detail": block.get("detail"), "pending_id": pid,
            "result": tr("kept suspended: it does not resume on its own. Release it with  arx undo  or end it "
                         "with  arx authorize {pid}", pid=pid)})


def _lock_of(finding: dict) -> dict | None:
    """El bloqueo vigente de la cuenta de este hallazgo, aunque venga de otro origen."""
    if finding.get("kind") != "login_users":
        return None
    user = str((finding.get("target") or {}).get("user") or "").partition("@")[0]
    return next((b for b in _load_blocks() if _is_account_lock(b) and b["revert"].get("user") == user), None)


def active_blocks(now=None) -> list[dict]:
    """Los bloqueos temporales vigentes (IP, puerto): lo que `arx unblock` puede levantar ya.
    Los que no caducan solos (cuenta, confinamiento) van por unlock/accept, no por aquí."""
    now = now or _base._now()
    return [b for b in _load_blocks() if not _holds_until_human(b)
            and not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now)]


def blocks_in_force(now=None) -> list[dict]:
    """Todo bloqueo de red o proceso vigente: los temporales sin caducar y los que esperan o tienen una decisión (el C2
    y el origen de una intrusión, sin plazo). Sin cuentas ni confinamientos. Lo que cuentan las métricas y lo que
    reparten los indicadores; `active_blocks` es solo lo que `arx unblock` levanta."""
    now = now or _base._now()
    return [b for b in _load_blocks() if (not _holds_until_human(b) or b.get("decision") in _base.BLOCK_DECISIONS)
            and not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now)]


def _liftable(block: dict) -> bool:
    """Lo que `unblock`/`arx undo` levanta: todo bloqueo, también los que esperan una decisión (C2 y origen de una
    intrusión). Una cuenta bloqueada (`arx unlock`) y un confinamiento (`arx accept`) tienen su propio camino."""
    return not _holds_until_human(block) or block.get("decision") in _base.BLOCK_DECISIONS


# ── decisiones sobre lo que una intrusión dejó bloqueado sin plazo (rc7) ─────────────────────────────────────────
DECISION_REMIND_S = 7 * 24 * 3600


def _permanent_path():
    return PERMANENT_FILE.path()


def _permanent() -> list[dict]:
    data = PERMANENT_FILE.read([])
    return [e for e in data if isinstance(e, dict) and isinstance(e.get("revert"), dict)] if isinstance(data, list) \
        else []


def _add_permanent(blocks: list[dict]) -> None:
    keep = _permanent()
    have = {repr(e["revert"]) for e in keep}
    for b in blocks:
        if isinstance(b.get("revert"), dict) and repr(b["revert"]) not in have:
            keep.append({k: b.get(k) for k in ("fp", "kind", "sev", "detail", "revert", "group", "decided_by",
                                               "decided_at") if b.get(k) is not None})
            have.add(repr(b["revert"]))
    PERMANENT_FILE.write(keep)


def _drop_permanent(blocks: list[dict]) -> None:
    gone = {repr(b.get("revert")) for b in blocks}
    keep = _permanent()
    left = [e for e in keep if repr(e["revert"]) not in gone]
    if len(left) != len(keep):
        PERMANENT_FILE.write(left)


def ensure_permanent(now=None) -> int:
    """Lo que alguien hizo permanente vuelve al registro si se perdió (estado borrado o reconstruido): el kernel lo
    repone después con todo lo demás. Devuelve cuántos se recuperaron."""
    perm = _permanent()
    if not perm:
        return 0
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        have = {repr(b.get("revert")) for b in blocks}
        back = [e for e in perm if repr(e["revert"]) not in have]
        for e in back:
            blocks.append({**{k: v for k, v in e.items() if k != "exp_o"}, "decision": "permanent",
                           "applied_at": _base._iso(now), "applied_t": now.timestamp(), "expires_at": None,
                           "restored_from": "permanent"})
        if back:
            _save_blocks(blocks)
    return len(back)


_upgraded = [False]
_C2_USER = re.compile(r"\b(?:on|en) ([a-z_][a-z0-9_.-]{0,31}\$?): [0-9a-fA-F.:\[\]]+:\d+$")


def upgrade_blocks(now=None) -> dict:
    """Lo que una versión anterior dejó registrado con otras reglas, a las de ahora (una vez por arranque):
    · el C2 de una intrusión confirmada que rc5/rc6 cortaron 7 días pasa a sin plazo, esperando tu decisión (en
      pruebas: el corte de su C2 caducaba el 17-dic y el bot volvería a llamar);
    · el origen de una intrusión cuya cuenta sigue bloqueada, igual;
    · los Tier 2 pendientes de orígenes de red («reapareció tras caducar el bloqueo») se retiran: ahora quien vuelve se
      bloquea solo y más tiempo, así que esperar tu palabra ya no tiene sentido.
    Devuelve {"c2": n, "origins": n, "pending": n}."""
    out = {"c2": 0, "origins": 0, "pending": 0}
    if _upgraded[0]:
        return out
    _upgraded[0] = True
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        locked = {b["revert"].get("user") for b in blocks if _is_account_lock(b)}
        changed = []
        for b in blocks:
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            exp = _base._parse_dt(b.get("expires_at"))
            if b.get("decision") in _base.BLOCK_DECISIONS or not exp or exp <= now or b.get("intent"):
                continue
            if rv.get("tool") == "nft_c2" and b.get("kind") == "c2_contact":
                m = _C2_USER.search(str(b.get("detail") or ""))   # rc6 no guardaba la cuenta: va en el detalle
                user = m.group(1) if m else ""
                b["group"] = b.get("group") or (f"intrusion:{user}" if user else "intrusion")
                out["c2"] += 1
            elif rv.get("tool") in ("nft_ip", "ufw_ip") and b.get("origin_of") in locked:
                b["group"] = b.get("group") or f"intrusion:{b['origin_of']}"
                out["origins"] += 1
            else:
                continue
            b["decision"], b["expires_at"], b["made_indefinite_at"] = "pending", None, _base._iso(now)
            b.pop("exp_o", None)
            b["native_until"] = _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
            b["nat_o"] = _obs_for(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
            changed.append(b)
        if changed:
            _save_blocks(blocks)
    # en el kernel: el elemento con plazo se cambia por uno con el plazo largo que Arx renueva (03-H5), en una sola
    # transacción (nft no cambia el plazo de uno que ya está)
    if changed and _base._is_linux_root() and nft._nft_available() and nft._nft_setup():
        for b in changed:
            try:
                name, element = nft._element_of(b["revert"])
            except (KeyError, ValueError):
                continue
            nft._nft_put(name, element, None)
    for b in changed:
        _base.record({"kind": "block_made_indefinite", "sev": "info", "detail": b.get("detail"), "group": b.get("group")})
    if _base._is_linux_root() and (nft._nft_available() or (runcmd.tool("ufw") and nft._ufw_active())):   # si aquí se puede bloquear
        stale = tier2.drop_pending(lambda p: p.get("kind") in _base.NET_ORIGIN_KINDS,
                             tr("network origins that come back are now blocked again on their own, for longer each "
                                "time"))
        out["pending"] = len(stale)
    return out


def _decidable_matches(ref: str, blocks: list[dict]) -> list[dict]:
    """Los bloqueos con decisión que nombra `ref`: el grupo de una intrusión (`intrusion:<cuenta>`), un prefijo de su
    huella (≥ 6), su IP o «IP:puerto»."""
    ref = str(ref or "").strip()
    if not ref:
        return []
    out = []
    for b in blocks:
        if b.get("decision") not in _base.BLOCK_DECISIONS:
            continue
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        names = {str(b.get("group") or ""), str(rv.get("ip") or "")}
        if rv.get("port") is not None:
            names.add(f"{rv.get('ip')}:{rv.get('port')}")
        if ref in names or (len(ref) >= 6 and str(b.get("fp") or "").startswith(ref)):
            out.append(b)
    return out


def pending_decisions() -> list[dict]:
    """Los bloqueos sin plazo que esperan a que alguien decida, agrupados: [{group, n, details, since}]."""
    groups: dict[str, dict] = {}
    for b in _load_blocks():
        if b.get("decision") != "pending":
            continue
        g = str(b.get("group") or str(b.get("fp") or "")[:10])
        e = groups.setdefault(g, {"group": g, "n": 0, "details": [], "since": b.get("applied_at")})
        e["n"] += 1
        if len(e["details"]) < 5:
            e["details"].append(str(b.get("detail") or ""))
        e["since"] = min(str(e["since"] or ""), str(b.get("applied_at") or "")) or e["since"]
    return sorted(groups.values(), key=lambda e: str(e["since"]))


def decide_blocks(ref: str, decision: str, by: str, now=None) -> tuple[bool, str]:
    """Mantener («kept») o hacer permanente un bloqueo sin plazo (o todos los de una intrusión). Endurece: no pide
    palabra. Levantarlo es `lift_blocks` (afloja: con palabra o código)."""
    if decision not in ("kept", "permanent", "shared"):
        return False, tr("unknown decision")
    now = now or _base._now()
    shared = decision == "shared"   # rc10: permanente y, además, avisado a la red de Arx con su informe
    if shared:
        decision = "permanent"
    with config.locked():
        blocks = _load_blocks()
        hits = _decidable_matches(ref, blocks)
        if not hits:
            return False, tr("no block waiting for a decision matches {q}", q=ref)
        for b in hits:
            b.update(decision=decision, decided_by=str(by)[:60], decided_at=_base._iso(now),
                     **({"shared": True} if shared else {}))
        _save_blocks(blocks)
        if decision == "permanent":
            _add_permanent(hits)
    n_shared = 0
    if shared:   # rc11: a la red por pares (la IA de este host lo revisa y un jurado de otros Arx lo valida)
        from arx.modules import peers
        n_shared = sum(1 for b in hits if peers.consider(b, by))
    what = tr("kept with no time limit") if decision == "kept" else (
        tr("made permanent and handed to the Arx network ({n} report(s) for the AI on this host to review)",
           n=n_shared) if shared and n_shared else
        tr("made permanent; not reported: this host is not in the Arx network or nothing here is reportable "
           "(arx network status)") if shared else tr("made permanent"))
    _base.record({"kind": "block_decision", "sev": "info", "decision": decision, "by": str(by)[:60],
            "detail": tr("{n} block(s) {what}: {d}", n=len(hits), what=what,
                         d="; ".join(str(b.get("detail") or "") for b in hits[:3]))})
    return True, tr("{n} block(s) {what}.", n=len(hits), what=what)


def lift_blocks(ref: str, by: str, now=None) -> tuple[bool, str]:
    """Levantar un bloqueo con decisión (o todos los de una intrusión). Quien llama ya comprobó la palabra o el código."""
    hits = _decidable_matches(ref, _load_blocks())
    if not hits:
        return False, tr("no block waiting for a decision matches {q}", q=ref)
    msgs, ok_all = [], True
    for fp in dict.fromkeys(str(b.get("fp") or "") for b in hits):
        ok, msg = unblock(fp, now, by=str(by)[:60] or "lift")
        ok_all &= ok
        msgs.append(msg)
    return ok_all, " · ".join(msgs)


@serialized("block_decisions", soft=True)
def remind_decisions(cfg: dict | None = None, now=None) -> dict | None:
    """Una vez por semana, mientras haya bloqueos sin plazo esperando: un aviso con lo que espera y sus botones."""
    pend = pending_decisions()
    if not pend:
        return None
    now = now or _base._now()
    path = config.state_dir() / "block-decisions.json"
    st = config.read_json(path, {}) or {}
    last = _base._parse_dt(st.get("reminded_at")) if isinstance(st, dict) else None
    if last is not None and (now - last).total_seconds() < DECISION_REMIND_S:
        return None
    config.write_json(path, {"reminded_at": _base._iso(now)}, soft=True)
    n = sum(e["n"] for e in pend)
    return {"sev": "med", "kind": "block_decisions",
            "detail": tr("{n} block(s) with no time limit are waiting for your decision (keep, make permanent or "
                         "lift): arx blocks", n=n),
            "why": tr("they stay until someone decides: an attacker's server, cut for a week, would be back after it"),
            "target": {"groups": [e["group"] for e in pend[:10]]},
            "fp_key": f"block_decisions|{now:%Y-%W}"}


def _query_net(query) -> str | None:
    """Z1: «arx unblock <red>»: la red en su forma canónica si `query` es una (con su prefijo), o None."""
    if "/" not in str(query):
        return None
    try:
        return str(ipaddress.ip_network(str(query), strict=False))
    except ValueError:
        return None


def unblock(query: str, now=None, by: str = "unblock", exact: bool = False) -> tuple[bool, str]:
    """Levanta YA un bloqueo temporal por IP exacta o por huella (prefijo, como accept; `exact`: la huella entera,
    como la pide el operador IA, 02-H9).
    Lo decide una persona; si reaparece, ya no se re-bloquea solo: escala al humano (como al expirar)."""
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        net = None
        try:
            ip = str(ipaddress.ip_address(str(query)))
            hits = [b for b in blocks if _liftable(b)
                    and isinstance(b.get("revert"), dict) and str(b["revert"].get("ip") or "") == ip]
        except ValueError:
            net = _query_net(query)
            hits = [b for b in blocks if _liftable(b)
                    and (isinstance(b.get("revert"), dict) and str(b["revert"].get("net") or "") == net if net
                         else str(b.get("fp") or "") == str(query) if exact
                         else str(b.get("fp") or "").startswith(str(query)))]
        if not hits:
            held = [b for b in blocks if not _liftable(b)
                    and (str(b.get("fp") or "").startswith(str(query))
                         or str((b.get("revert") or {}).get("ip") or "") == str(query))]
            if held:
                return False, tr("that one does not expire on its own: lift it with arx unlock "
                                 "(account) or arx accept (confinement)")
            return False, tr("no block in force matches {q}", q=query)
        if len({b.get("fp") for b in hits}) > 1 and not net:   # una red: todo lo de esa red, que es un solo elemento
            return False, tr("several blocks match {q}: be more specific", q=query)
        # B85: un hallazgo puede tener varias acciones (el canal C2 y la suspensión de una reverse shell, las dos
        # direcciones de un contenedor aislado): levantarlo es levantarlas todas, no quedarse a medias
        lifted, dones = [], []
        for b in hits:
            # fuera de Linux con root solo se decide y se registra («plan»); con root, un None es que NO se deshizo
            # (rev-013 cierre, K1): nunca un «levantado» que no se hizo
            done = actuators._apply_revert(b.get("revert")) if _base._is_linux_root() else "plan"
            if done is None:
                continue  # su reversión no es válida: sigue en vigor y se dice
            lifted.append(b)
            dones.append(done)
        if not lifted:
            return False, tr("the revert of that block is not valid: it stays in force")
        for b in lifted:
            blocks.remove(b)
        _save_blocks(blocks)
        _drop_permanent(lifted)
        for b in lifted:   # Z1: el freno de un /64 levantado no lo vuelven a poner los fallos de antes
            if (b.get("revert") or {}).get("tool") == "nft_sshslownet":
                netmem.note_lifted64(str(b["revert"].get("net")), b.get("ips") or [], now)
        _note_reverted(lifted, by)
        st = findings_store.load_findings()
        if lifted[0].get("fp") in st:
            st[lifted[0]["fp"]]["blocked_before"] = True
            findings_store._save_findings(st)
    b = lifted[0]
    _base.record({"kind": "block_lifted", "detail": b.get("detail"), "by": "operator",
            "reverted": dones[0] if len(dones) == 1 else dones, **reverted_kinds(lifted, by)})
    held = actors.lifted_text(lifted)
    if len(lifted) < len(hits):
        return True, tr("block lifted: {detail} ({n} action(s) could not be reverted and stay in force)",
                        detail=b.get("detail"), n=len(hits) - len(lifted)) + held
    return True, tr("block lifted: {detail}", detail=b.get("detail")) + held


# ── deshacer (W0, 0.1.0): un solo sitio para todo lo que Arx hizo por su cuenta ─────────────────────────────────
# `arx unblock`, `arx unlock`, `arx accept` (confinamiento) y `arx restore` siguen; `arx undo` los reúne y es lo que
# usarán el botón «Revertir» del operador IA y la consola. Deshacer es aflojar: quien llama comprueba la palabra (o el
# código de un solo uso) antes. Lo deshecho queda anotado como decisión del dueño: si vuelve, se observa y se avisa.
UNDO_KINDS = ("block", "confinement", "account", "quarantine")


def undoable(now=None) -> list[dict]:
    """[{id, kind, detail, since, until, user?, ip?}] de lo vigente que Arx aplicó y se puede deshacer."""
    now = now or _base._now()
    out = []
    seen: dict[str, dict] = {}
    for b in _load_blocks():
        held = _holds_until_human(b)
        exp = _base._parse_dt(b.get("expires_at"))
        if not held and exp and exp <= now:
            continue
        revert = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        kind = "account" if _is_account_lock(b) else "confinement" if revert.get("tool") == "confine" else "block"
        item = {"id": str(b.get("fp") or "")[:10], "kind": kind, "detail": b.get("detail"),
                "since": b.get("applied_at"), "until": None if held else b.get("expires_at")}
        if b.get("actor") and (parts := [{"id": str(m["fp"])[:10], "detail": m.get("detail")}
                                         for m in b.get("also") or [] if m.get("fp")]):
            item["holds"] = parts   # cada cosa que reúne se puede soltar sola, por la huella de su aviso
        if kind == "block" and b.get("fp") and (prev := seen.get(str(b["fp"]))):
            prev["actions"] += 1  # B85: las acciones de un mismo hallazgo se deshacen juntas
            if more := [m for m in item.get("holds") or [] if m not in (prev.get("holds") or [])]:
                prev["holds"] = [*(prev.get("holds") or []), *more]
            if revert.get("ip") and not prev.get("ip"):
                prev["ip"] = str(revert["ip"])
            continue
        if kind == "account":
            item["user"] = revert.get("user")
        if revert.get("ip"):
            item["ip"] = str(revert.get("ip"))
        if kind == "block":
            item["actions"] = 1
            if b.get("fp"):
                seen[str(b["fp"])] = item
        out.append(item)
    for q in quarantine.list_quarantine():
        if q.get("copy"):
            continue  # una copia de evidencia no quitó nada: no hay nada que deshacer
        out.append({"id": q["id"], "kind": "quarantine", "detail": q.get("origin"), "since": q.get("at"),
                    "until": None})
    return out


def undo_ref(fp: str, now=None) -> str | None:
    """Lo que `arx undo` recibe para soltar lo que Arx hizo por este aviso, o None si no hay nada suyo en vigor: es lo
    que la alerta y `arx explain` ofrecen (se mira al enseñarlo: lo que ya se soltó no se ofrece)."""
    fp, now = str(fp or ""), now or _base._now()
    if not fp:
        return None
    for b in _load_blocks():
        exp = _base._parse_dt(b.get("expires_at"))
        if not _holds_until_human(b) and exp and exp <= now:
            continue
        if fp == str(b.get("fp") or "") or any(fp == str(m.get("fp") or "") for m in b.get("also") or []):
            return fp[:10]
    return None


def release_confinement(fp_prefix: str, now=None) -> tuple[bool, str]:
    """Suelta un confinamiento sin enseñárselo a la base (eso es `arx accept`): si vuelve, se observa y se avisa."""
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in blocks if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
                and str(b.get("fp") or "").startswith(fp_prefix)]
        if len(hits) != 1:
            return False, (tr("several confinements match {q}: be more specific", q=fp_prefix) if hits
                           else tr("no confinement matches {q}", q=fp_prefix))
        b = hits[0]
        done = confinement._release_confinement(b["revert"]) if _base._is_linux_root() else None
        blocks.remove(b)
        _save_blocks(blocks)
        _note_reverted([b], "release")
    if b.get("fp"):
        accounts_lock._mark_cleared(b["fp"], now)
    _base.record({"kind": "confinement_lifted", "detail": b.get("detail"), "by": "operator", "reverted": done,
                  **reverted_kinds([b])})
    return True, tr("confinement lifted: {detail}", detail=b.get("detail")) + actors.lifted_text([b])


def undo(ref: str, now=None) -> tuple[bool, str]:
    """Deshace UNA acción por su id (prefijo de huella), id de cuarentena, IP o cuenta."""
    ref = str(ref or "").strip()
    if not ref:
        return False, tr("say what to undo:  arx undo  lists it")
    items = undoable(now)
    exact = [i for i in items if i["id"] == ref or i.get("user") == ref or i.get("ip") == ref]
    hits = exact or [i for i in items if i["kind"] != "quarantine" and i["id"].startswith(ref)]
    if not hits:
        return actors.release_member(ref) or (False, tr("nothing Arx did matches {q}", q=ref))
    if len(hits) > 1:
        return False, tr("several actions match {q}: be more specific", q=ref)
    it = hits[0]
    if it["kind"] == "quarantine":
        done = quarantine.restore_quarantined(it["id"], by_hand=True)
        ok = quarantine.restore_done(done)
        return ok, str(done)
    if it["kind"] == "account":
        done = accounts_lock.unlock_account(it["user"])
        if revert_failed(done):
            return False, tr("{done}. The account stays locked.", done=done)
        if it["id"]:
            _mark_cleared_prefix(it["id"], now)
        return True, tr("account '{user}' unlocked: {done}", user=it["user"], done=done)
    if it["kind"] == "confinement":
        return release_confinement(it["id"], now)
    # por la huella del elemento elegido, no por su IP: la misma IP puede estar bloqueada por otro hallazgo, y
    # `unblock(ip)` se negaría por ambigua (revisión de la fase 1)
    return unblock(it["id"] or it.get("ip"), now, by="undo")


def _mark_cleared_prefix(prefix: str, now=None) -> None:
    for fp in findings_store.load_findings():
        if isinstance(fp, str) and fp.startswith(prefix):
            accounts_lock._mark_cleared(fp, now)
            return


def _active_block(fp: str, now=None) -> dict | None:
    import copy
    now = now or _base._now()
    for b in _blocks_for_reading():
        exp = _base._parse_dt(b.get("expires_at"))
        if b.get("fp") == fp and (_holds_until_human(b) or (exp and exp > now)):
            return copy.deepcopy(b)   # de la lectura de esta decisión: una copia
    return None


def _proven_listeners(finding: dict) -> bool:
    """Every program listening on that port, on any address, has proven where it comes from: the block covers the whole
    port, and a finding speaks only of the listeners of one scope."""
    from arx.modules import provenance
    prov, target = finding.get("provenance") or {}, finding.get("target") or {}
    if prov.get("verified") is not True:
        return False
    proven = {int(p) for p in prov.get("pids") or []}
    there = provenance._listener_pids(str(target.get("proto", "tcp")), int(target["port"]))
    return bool(there) and all(p in proven or provenance.verify_process(p).get("verified") is True for p in there)


def lift_proven_port(finding: dict, now=None) -> str:
    """The port Arx closed on its own before knowing whose it was, opened again once every program listening on it has
    proven to come from a package. What a person decided, or belongs to an intrusion, stays. Returns what to add to the
    status. Only ports: another program could still be running from the path of a contained one."""
    target = finding.get("target") or {}
    if finding.get("kind") != "listen_ports" or not target.get("port") \
            or (finding.get("provenance") or {}).get("verified") is not True:
        return ""
    fp, now = policy.fingerprint(finding), now or _base._now()
    blk = _active_block(fp, now)
    rv = blk.get("revert") if blk else None
    if not isinstance(rv, dict) or rv.get("tool") not in ("nft", "ufw") or rv.get("ip") or rv.get("net") \
            or str(rv.get("port")) != str(target["port"]) or str(rv.get("proto") or "tcp") != str(target.get("proto") or "tcp") \
            or blk.get("by_person") or blk.get("decision") or blk.get("held_at") or _holds_until_human(blk) or nft._never_lift(blk):
        return ""
    with decide._acting(fp):   # 04-M2
        undone = _proven_listeners(finding) and (not _base._is_linux_root() or actuators._apply_revert(rv) is not None)
    if not undone:
        return ""   # another listener is not proven, or the kernel keeps it: looked at again in the next sweep
    with config.locked():
        blocks = _load_blocks()
        _save_blocks([b for b in blocks if not (b.get("fp") == fp and b.get("revert") == rv)])
    _base.record({"kind": "block_lifted", "detail": finding.get("detail"), "by": "proven", "fp": fp, "reverted": rv})
    return tr(" · the port was blocked and is open again: its program comes from {package}",
              package=str((finding.get("provenance") or {}).get("package") or tr("a package")))


# ── freno de seguridad ───────────────────────────────────────────────────────
# Frenar el origen de una inundación tiene su propio cupo: si gastara el freno general, un atacante lo agotaría con
# cinco acciones baratas (un oyente, un fichero) y después dejaría ciego a Arx sin que nadie lo frenase.
OWN_BUDGET = {"sensor_loss": "throttle"}
MAX_THROTTLES_PER_HOUR = 5


def _actions_file(budget: str = ""):
    """La entrada del registro de las acciones de un presupuesto (la general, o la de un presupuesto propio)."""
    return ACTIONS_OF_FILE if budget else ACTIONS_FILE


def _actions_path(budget: str = ""):
    return _actions_file(budget).path(budget or None)


def verified_origin(finding: dict | None) -> bool:
    """H3: ¿el bloqueo /32 de un origen cuya prueba no se falsifica? La fuerza bruta o la contraseña adivinada que el
    journal atribuye a sshd por su _EXE (fallos sobre una conexión TCP completa). Nunca lo que sale de un fichero de
    syslog (M3: cualquier cuenta escribe en él con `logger`), de un registro que el cliente o la cuenta web pueden
    escribir, una vacuna (M4: prueba que la IP es real, no que atacara), lo que solo tiene SYN, una red entera ni el
    origen de una intrusión (ese no caduca)."""
    f = finding or {}
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    if f.get("kind") not in ("auth_bruteforce", "credential_guessed") or not t.get("ip") or t.get("net") \
            or f.get("origin_of"):
        return False
    return not (netmem.syn_only(f) or t.get("web_log") or t.get("log_file") or t.get("unverified")
                or t.get("not_blocked"))


def brake_class(finding: dict | None) -> str:
    """El cupo que gasta la acción: el de su tipo (arx.kinds), salvo en la red, donde manda la prueba (H3): «ip» o
    «guessed» si no se falsifica, «scan» si solo hay SYN."""
    cls = _base.BRAKE_CLASS.get((finding or {}).get("kind"), "other")
    if cls == "net" and finding:
        if netmem.syn_only(finding):
            return "scan"
        if verified_origin(finding):
            return "guessed" if finding.get("kind") == "credential_guessed" else "ip"
    return cls


def _quota_key(origin: str, legit64=frozenset()) -> str:
    """M1: una dirección cuenta una vez en el cupo «ip», y en IPv6 cuenta su /64 (de un mismo sitio, y barato de
    multiplicar). Y1: salvo un /64 con algo legítimo dentro (`legit64`, netmem._legit_nets64), que nunca se bloquea
    entero: ahí cada dirección gasta su cupo, y quien rota direcciones dentro de él acaba frenado."""
    ip = str(origin or "").removeprefix("ip:")
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return str(origin or "")
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        net = str(ipaddress.ip_network(f"{a}/64", strict=False))
        return str(a) if net in legit64 else net
    return str(a)


def _clear(finding: dict | None) -> bool:
    """Lo más claro de una fuerza bruta: muchos fallos o muchos nombres de cuenta inventados."""
    t = (finding or {}).get("target") if isinstance((finding or {}).get("target"), dict) else {}
    try:
        fails = int(t.get("fails") or 0)
    except (TypeError, ValueError):
        fails = 0
    return fails >= _base.CLEAR_FAILS or len(t.get("invalid_users") or []) >= _base.CLEAR_INVALID


def brake_origin(finding: dict | None) -> str:
    """Quién provoca la acción, en lo que el atacante no puede multiplicar gratis dentro de un mismo ataque: la IP
    de origen; si no hay, la unidad, el ejecutable o la cuenta; si no, la propia huella del hallazgo."""
    f = finding or {}
    t = f.get("target") or {}
    for key in ("ip", "unit", "exe", "user", "path"):
        if t.get(key):
            return f"{key}:{t[key]}"
    return f"fp:{policy.fingerprint(f)}" if f else ""


def _action_entries(now=None, budget: str = "") -> list[dict]:
    """Acciones de la última hora como {at, cls, origin}. Una entrada antigua (solo la hora) cuenta en «other»."""
    now = now or _base._now()
    cutoff = now - timedelta(hours=1)
    out = []
    for e in _actions_file(budget).read([], part=budget or None) or []:
        e = e if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
        if (_base._parse_dt(e.get("at")) or cutoff) > cutoff:
            out.append(e)
    return out


def recent_actions(now=None, budget: str = "") -> list[str]:
    return [e.get("at") for e in _action_entries(now, budget)]


def _used(entries: list[dict], cls: str) -> int:
    if cls == "ip":
        origins = [e.get("origin") for e in entries if e.get("cls") == "ip"]
        legit64 = netmem._legit_nets64() if any(":" in str(o) for o in origins) else frozenset()
        return len({_quota_key(o, legit64) for o in origins})
    return sum(1 for e in entries if e.get("cls") == cls)


def brake_state(now=None, sev: str | None = None, finding: dict | None = None, entries: list | None = None) -> dict | None:
    """El cupo agotado que frena esta acción, {"quota", "n", "limit"} (más "origin" si es el de un origen), o None si no
    se frena. Sin hallazgo, solo el techo total de lo local (lo que muestran status y Telegram)."""
    entries = _action_entries(now) if entries is None else entries
    reserve = _base.CRIT_RESERVE if sev == "crit" else 0
    cls = brake_class(finding) if finding is not None else None
    if cls in _base.OWN_QUOTAS:
        # H3: los cupos propios de la red. Ni cuentan para el techo total ni los frena: un escaneo falsificado no deja
        # sin bloquear la fuerza bruta, y nada de la red deja sin contener un proceso o un puerto nuevo
        limit = _base.CLASS_LIMIT[cls] + reserve
        n = _used(entries, cls)
        if n < limit:
            return None
        if cls == "ip" and _clear(finding) and n < limit * _base.VERIFIED_HARD:
            return None   # M1: al llenarse, lo más claro sigue
        return {"quota": cls, "n": n, "limit": limit}
    local = [e for e in entries if e.get("cls") not in _base.OWN_QUOTAS]
    n = _total(local)
    if n >= _base.MAX_TIER1_PER_HOUR + reserve:
        return {"quota": "total", "n": n, "limit": _base.MAX_TIER1_PER_HOUR + reserve}
    if finding is None:
        return None
    # El cupo de cada clase es del actor (la cuenta, el servicio o el contenedor que lo provoca): el que lo agota sigue
    # contenido, en una sola contención suya (response.actors), y los demás conservan el suyo
    actor = actors.actor_key(finding)
    limit = _base.CLASS_LIMIT.get(cls, _base.CLASS_LIMIT["other"]) + reserve
    n = _used([e for e in local if (e.get("actor") or actors.ACTOR_UNKNOWN) == actor], cls)
    if n >= limit:
        return {"quota": "actor", "actor": actor, "cls": cls, "n": n, "limit": limit}
    if actors.unknown(actor):   # y todo lo desconocido junto, el del servidor: en el techo cuenta como uno
        n, limit = sum(1 for e in local if actors.unknown(e.get("actor"))), _base.MAX_TIER1_PER_HOUR + reserve
        if n >= limit:
            return {"quota": "unknown", "actor": actor, "n": n, "limit": limit}
    origin = brake_origin(finding)
    # El límite por origen acota el daño de un falso positivo en algo LOCAL (una unidad, un programa, una cuenta). A la IP
    # de un atacante no se le aplica: volver a cortarla no añade riesgo, y frenarla dejaba sin contener la cuarta fase
    # de un ataque encadenado desde una sola IP (lab 6b de la 0.1.0: escaneo, fuerza bruta, shell bash, shell python).
    if not origin or origin.startswith("ip:"):
        return None
    n = sum(1 for e in entries if e.get("origin") == origin and e.get("cls") == cls)
    limit = _base.PER_ORIGIN_LIMIT + reserve
    return {"quota": "origin", "origin": origin, "actor": actor, "n": n, "limit": limit} if n >= limit else None


def _total(local: list[dict]) -> int:
    """Lo que cuenta en el techo total: de cada actor, como mucho ACTOR_TOTAL (las entradas sin actor, de una versión
    anterior, enteras). Lo que no se sabe de quién es, junto."""
    by: dict[str, int] = {}
    for e in local:
        if e.get("actor"):
            k = actors.ACTOR_UNKNOWN if actors.unknown(e["actor"]) else e["actor"]
            by[k] = by.get(k, 0) + 1
    return sum(min(n, _base.ACTOR_TOTAL) for n in by.values()) + sum(1 for e in local if not e.get("actor"))


def exhausted_quotas(now=None) -> list[dict]:
    """B3: los cupos agotados ahora (los de la red, los de cada actor y el techo de lo local), para status y Telegram."""
    entries = _action_entries(now)
    by: dict[tuple, int] = {}
    lost = 0
    for e in entries:
        if e.get("actor") and e.get("cls") not in _base.OWN_QUOTAS:
            by[(e["actor"], e.get("cls"))] = by.get((e["actor"], e.get("cls")), 0) + 1
            lost += actors.unknown(e["actor"])
    out = [{"quota": cls, "n": n, "limit": _base.CLASS_LIMIT[cls]} for cls in _base.OWN_QUOTAS
           if (n := _used(entries, cls)) >= _base.CLASS_LIMIT[cls]]
    out += [{"quota": "actor", "actor": a, "cls": c, "n": n, "limit": limit} for (a, c), n in by.items()
            if n >= (limit := _base.CLASS_LIMIT.get(c, _base.CLASS_LIMIT["other"]))]
    if lost >= _base.MAX_TIER1_PER_HOUR:
        out.append({"quota": "unknown", "n": lost, "limit": _base.MAX_TIER1_PER_HOUR})
    if (st := brake_state(now, entries=entries)):
        out.append(st)
    return out


def breaker_tripped(now=None, sev: str | None = None, finding: dict | None = None) -> bool:
    """¿Se frena esta acción? Sin hallazgo, solo el techo total de lo local (lo que muestran status y Telegram)."""
    return brake_state(now, sev, finding) is not None


_QUOTA_TEXT = {"ip": N_("blocks of addresses with verified evidence"),
               "guessed": N_("blocks for guessed passwords"),
               "scan": N_("blocks for port scans (SYN packets anyone can forge)"),
               "flood": N_("brakes on connection floods"), "port": N_("actions on new ports"),
               "net": N_("other network actions"), "proc": N_("actions on processes"),
               "svc": N_("actions on services"), "other": N_("other actions"),
               "unknown": N_("actions on what is of unknown origin"),
               "total": N_("automatic actions on this host")}


def quota_text(state: dict | None) -> str:
    """El nombre del cupo agotado, para el estado del hallazgo (H3: nombraba la IP como si ella lo hubiera agotado)."""
    st = state or {}
    if st.get("quota") == "actor":
        return tr("{actions} of {who}", actions=tr(_QUOTA_TEXT.get(str(st.get("cls")), _QUOTA_TEXT["other"])),
                  who=actors.actor_key_text(st.get("actor")))
    if st.get("quota") == "origin":
        return tr("actions on {origin}", origin=st.get("origin") or "?")
    return tr(_QUOTA_TEXT.get(str(st.get("quota")), _QUOTA_TEXT["other"]))


def _note_action(now=None, budget: str = "", finding: dict | None = None) -> None:
    now = now or _base._now()
    cls = brake_class(finding) if finding else "other"
    entry = {"at": _base._iso(now), "cls": cls,
             **({"actor": actors.actor_key(finding)} if finding and cls not in _base.OWN_QUOTAS else {}),
             "origin": brake_origin(finding) if finding else "", **({"o": m} if (m := _obs_for(now)) else {}),
             **({"fp": policy.fingerprint(finding), "by": f"{os.getpid()}:{threading.get_ident()}"} if finding else {})}
    with config.locked():   # 03-H7: el origen de una intrusión (sin cerrojo) y el barrido a la vez se comían acciones
        entries = _action_entries(now, budget)
        # revisión H: la misma huella en el mismo minuto anotada por OTRO actor (otro proceso u otro hilo: el de exec y
        # el barrido) es la misma acción vista dos veces; el mismo actor repitiendo es otra acción
        if entry.get("fp") and any(e.get("fp") == entry["fp"] and str(e.get("at"))[:16] == entry["at"][:16]
                                   and e.get("by") and e.get("by") != entry["by"] for e in entries):
            return
        _actions_file(budget).write(entries + [entry], soft=True, part=budget or None)


def undecide_blocks(ref: str) -> tuple[bool, str]:
    """Deshace «mantener» o «permanente» de un bloqueo con decisión: sigue bloqueado y vuelve a esperar una decisión.
    Lo permanente deja de serlo (sale de la lista que lo repone)."""
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in _decidable_matches(ref, blocks) if b.get("decision") in ("kept", "permanent")]
        if not hits:
            return False, tr("no decided block matches {q}", q=ref)
        if any(b.get("decision") == "permanent" for b in hits):
            _drop_permanent([b for b in hits if b.get("decision") == "permanent"])
        for b in hits:
            b["decision"] = "pending"
            for k in ("decided_by", "decided_at", "shared"):
                b.pop(k, None)
        _save_blocks(blocks)
    return True, tr("{n} block(s) still in force and waiting for your decision again", n=len(hits))


def revert_failed(done: str | None) -> bool:
    """¿El revert dice que no pudo? Todo mensaje de ese fallo empieza por este texto (en los dos idiomas)."""
    return i18n.starts(done, "could not")
