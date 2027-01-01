"""Arx · response · decide: la decisión: una huella a la vez y lo que se hace con cada hallazgo (handle) (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import threading
import time

from arx import config, obstime
from arx.i18n import tr
from arx.modules import treeops, vitals
from arx.modules.response import (_base, accounts_lock, actors, actuators, blocking, confinement, findings_store, intents,
                                  netmem, policy, tier1, tier2)


# Revisión independiente (baja): la hora de la decisión viaja a las acciones (lo que ya estaba bloqueado se mide con
# ella, y el registro nace con ella), sin cambiar la firma de cada ejecutor. Por hilo.
_decision = threading.local()


def _only_unread(finding: dict) -> bool:
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    return provenance._only_unread(finding)


def _decision_now():
    return getattr(_decision, "now", None)


# Revisión independiente (H, diseño 7a): con el cerrojo de estado suelto durante la acción (04-M2), dos `handle` del
# MISMO hallazgo a la vez (el hilo de exec y el barrido; el guardián y un `arx guard --once --enforce`) actuaban los
# dos: dos registros, dos acciones del freno (minero 1/10, fuerza bruta 2/10 en la VM). Ahora cada hallazgo reserva su
# huella mientras se decide y se actúa: un `flock` por franja (ACT_STRIPES ficheros en /run/arx/act, por el hash de la
# huella), tomado ANTES que el cerrojo de estado (orden: franja → estado, siempre igual; nadie toma una franja con el
# estado tomado). El segundo espera a que el primero termine y entonces ve «ya contenido». Si la espera vence (otro
# atascado más de ACT_WAIT_S), sigue sin reserva: nunca se queda sin contener por esperar.
_SEV_RANK = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
ACT_STRIPES = 256
ACT_WAIT_S = 120.0
_stripe_stopped: dict[int, dict] = {}


@contextlib.contextmanager
def _reserve_fp(fp: str):
    try:
        import fcntl
    except ImportError:
        yield
        return
    base = config.run_dir() or config.state_dir()
    n = int(hashlib.sha1(str(fp).encode("utf-8", "surrogateescape")).hexdigest()[:4], 16) % ACT_STRIPES
    fd = None
    try:
        (base / "act").mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(base / "act" / f"{n:02x}.lock", os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        # revisión N9: un titular PARADO (un `arx` con Ctrl+Z que tiene la franja) haría esperar ACT_WAIT_S cada vez;
        # como en config.locked (R10), mientras siga siendo ese proceso y siga parado, la espera es casi cero
        wait = ACT_WAIT_S
        held = _stripe_stopped.get(n)
        if held:
            now_st = config._proc_state(held["pid"])
            if now_st and now_st.get("state") in ("T", "t") and now_st.get("start") == held.get("start"):
                wait = config.STOPPED_HOLDER_WAIT_S
            else:
                _stripe_stopped.pop(n, None)
        deadline = time.monotonic() + wait
        delay = 0.005
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _stripe_stopped.pop(n, None)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    h = config._holder(fd)
                    if h and h.get("state") in ("T", "t"):
                        _stripe_stopped[n] = h
                    os.close(fd)
                    fd = None
                    break
                time.sleep(delay)
                delay = min(delay * 2, 0.05)
    except OSError:
        if fd is not None:
            os.close(fd)
        fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


# Lo que se está haciendo, a la vista de los demás: antes de soltar el cerrojo de estado para actuar se deja una marca con
# la huella, el pid, su nacimiento y el arranque; se quita con el cerrojo ya retomado, cuando la contención está en el
# registro. Otra decisión sobre la misma huella la ve y no la repite, haya esperado o no a la franja. Es un enlace
# simbólico: se crea de una vez, falla si ya existe y, por corto, cabe en su propio inodo (vale con /run lleno).
_doing: dict[str, int] = {}   # huella → hilo de este proceso que está actuando


def _doing_path(fp: str):
    name = hashlib.sha1(str(fp).encode("utf-8", "surrogateescape")).hexdigest()
    return (config.run_dir() or config.state_dir()) / "act" / f"{name}.doing"


def _doing_mine() -> str:
    return f"{os.getpid()}:{intents._own_birth() or ''}:{obstime._readings()[2] or ''}"


def _doing_set(fp: str) -> bool:
    """Deja la marca de esta huella; la de otro que ya no actúa (muerto, o de otro arranque) se sustituye. False si este
    hilo ya la tiene (una decisión dentro de otra): la quita quien la puso."""
    if _doing.get(fp) == threading.get_ident():
        return False
    _doing[fp] = threading.get_ident()
    path = _doing_path(fp)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        treeops.remove(path, missing_ok=True)
        os.symlink(_doing_mine(), path)
    except OSError as e:   # sin marca se actúa igual: la franja sigue siendo la primera barrera
        vitals.swallowed("response._doing_set", e)
    return True


def _doing_clear(fp: str) -> None:
    if _doing.get(fp) != threading.get_ident():   # ya es de otro hilo: la quita él
        return
    del _doing[fp]
    path = _doing_path(fp)
    with contextlib.suppress(OSError):
        if os.readlink(path) == _doing_mine():
            treeops.remove(path, missing_ok=True)


def _doing_by(fp: str) -> int | None:
    """El pid de quien está actuando ahora mismo sobre esta huella, o None. Uno parado (Ctrl+Z) no va a terminar: solo
    cuenta si lo suyo ya está hecho en el sistema."""
    try:
        pid, birth, boot = os.readlink(_doing_path(fp)).split(":", 2)
        who = {"intent_pid": int(pid), "intent_birth": int(birth) if birth else None, "intent_boot": boot}
    except (OSError, ValueError):
        who = {"intent_pid": os.getpid()} if fp in _doing else None
    if who is None or not intents._intent_writer_alive(who):
        return None
    pid = who["intent_pid"]
    if pid == os.getpid():
        return pid if _doing.get(fp, threading.get_ident()) != threading.get_ident() else None
    if (config._proc_state(pid) or {}).get("state") in ("T", "t") and not any(
            it.get("fp") == fp and it.get("intent_pid") == pid and intents._intent_applied(it)[0] is True
            for it in intents._load_intents()):
        return None
    return pid


@contextlib.contextmanager
def _acting(fp: str):
    """Actuar sobre esta huella: la marca, con el cerrojo aún tomado; la acción, sin él (04-M2: ni la CLI ni Telegram
    esperan detrás de un nft o un systemctl); y la marca fuera, con el cerrojo otra vez."""
    mine = _doing_set(fp)
    try:
        with config.released():
            yield
    finally:
        if mine:
            _doing_clear(fp)


ALREADY_BLOCKED_MED = frozenset({"auth_bruteforce", "port_scan"})
BLOCK_LAG_S = 600   # lo que puede tardar en leerse una línea de antes del bloqueo (barrido de respaldo y diario)


def _block_age(ip: str, now) -> float | None:
    """Segundos desde el bloqueo más reciente de esa IP según el registro de bloqueos de Arx, o None. R5: con la
    lectura única de esta decisión (M2 de respuesta), no una entera de más."""
    ages = []
    for b in blocking._blocks_for_reading():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        t = _base._parse_dt(b.get("applied_at")) if rv.get("ip") == ip else None
        if t is not None:
            ages.append((now - t).total_seconds())
    return min(ages) if ages else None


def handle(finding: dict, enforce: bool = False, authorized: bool = False,
           cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo (ver `_handle`)."""
    from arx.ai import privacy
    privacy.note_finding(finding)   # 0.1.3: where a person logs in from is never said outside in clear
    now = now or _base._now()
    prev = _decision_now()
    prev_blocks, prev_read = getattr(_decision, "blocks", None), getattr(_decision, "blocks_read", False)
    _decision.now, _decision.blocks, _decision.blocks_read = now, [], False   # M2: una lectura de los bloqueos por decisión
    try:
        if config.holds("state"):   # quien llama ya tiene el estado: tomar la franja después rompería el orden
            return _handle(finding, enforce, authorized, cfg, now)
        with _reserve_fp(policy.fingerprint(finding)):
            return _handle(finding, enforce, authorized, cfg, now)
    finally:
        finding.pop("_actor", None)   # quién lo provocó se supo para esta decisión (outcome lleva su clave)
        _decision.now, _decision.blocks, _decision.blocks_read = prev, prev_blocks, prev_read


FILES_MAX = 64     # los que se recuerdan de cada aviso


def _says(detail: str, path: str) -> bool:
    """¿Nombra ese texto ese fichero, con su ruta o solo con su nombre?"""
    name = os.path.basename(path)
    return path in detail or bool(name) and bool(re.search(rf"(?<![\w./-]){re.escape(name)}(?!\.?[\w/-])", detail))


def _more_files(finding: dict, entry: dict, outcome: dict) -> bool:
    """El mismo programa quiso leer otro fichero que solo lee Arx: es el mismo aviso, pero se dice otra vez y los nombra todos.
    Con los mismos ficheros, nada. ¿Cambió lo que se recuerda?"""
    files = (finding.get("target") or {}).get("files")
    if finding.get("kind") not in ("self_secrets_read", "self_tamper") or not isinstance(files, list):
        return False
    files = [str(f)[:4096] for f in files]
    # lo guardado por una versión anterior no lleva la lista: los nombra el detalle, a veces sin la ruta
    had = [] if outcome["new"] else list(entry.get("files") or [f for f in files if _says(str(entry.get("detail")), f)])
    more = [f for f in files if f not in had]
    if not more or len(had) >= FILES_MAX:
        return False
    entry["files"] = (had + more)[:FILES_MAX]
    if outcome["new"]:
        return True
    before = [f for f in had if f not in files]
    outcome["renotify"] = "files"
    outcome["detail"] = entry["detail"] = (finding.get("detail") or "") + (
        tr("  · Before, also: {files}", files=", ".join(before)) if before else "")
    for k in ("set", "item"):              # lo que se puede aceptar no se pierde
        if finding.get(k) and not entry.get(k):
            entry[k] = finding[k]
    return True


def _handle(finding: dict, enforce: bool = False, authorized: bool = False,
            cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo. Devuelve el desenlace.

    `outcome["new"]` es True solo la primera vez que se ve esta amenaza: es la señal que
    usan las alertas y el motor LLM para no repetirse cada barrido.
    """
    now = now or _base._now()
    plan = policy.classify(finding)
    if plan.get("recheck_tx"):   # esperar a que cierre la transacción, como mucho media hora (un cerrojo retenido)
        try:
            since = float((findings_store.FINDINGS_FILE.read({}).get(policy.fingerprint(finding)) or {}).get("recheck_tx") or 0)
        except (TypeError, ValueError):
            since = 0.0
        if since and now.timestamp() - since > policy.TX_WAIT_MAX_S:
            plan = policy.classify(finding, tx_wait_over=True)
    tier = plan["tier"]
    fp = policy.fingerprint(finding)
    burst = finding.get("burst") if isinstance(finding.get("burst"), dict) else None  # un estado más de la ráfaga de un fichero
    outcome = {
        "fp": fp,
        "sev": finding.get("sev"),
        "detail": finding.get("detail"),
        "tier": tier,
        "remediation": plan["action"],
        "reversible": plan["reversible"],
        "finding_kind": finding.get("kind"),
        # PID + nacimiento + ejecutable conservan la identidad del exec; también viajan las
        # razones de alerta sin contención. `record` aplica redacción recursiva a todo el outcome.
        "target": finding.get("target") or {},
        # el porqué viaja con el incidente: quien lee una alerta tiene que poder decidir con él
        "why": finding.get("why"),
    }
    from arx.modules.selfprofile import section
    batch = findings_store._batch_state()
    with config.locked():
        if findings_store.decided_since(fp):   # 0.1.3: accepted between this sweep's look and now: that decides
            status = tr("already accepted while this sweep was under way: nothing to do")
            if not authorized and actuators.stopped_unheld(finding):
                with _acting(fp):
                    if actuators.let_go(finding):
                        status += tr(" · it had been stopped on the spot: released, it goes on")
            return {**outcome, "tier": 0, "new": False, "status": status}
        with section("handle.read_findings"):
            st = findings_store._read_findings()  # lo de disco; lo pendiente se suma al guardar (`_merge_pending`)
        if batch["depth"] and batch["entries"]:   # 04-M3: lo de este barrido que aún no está en disco
            st.update({k: dict(v[0]) for k, v in batch["entries"].items()})
        on_disk = fp in st and fp not in batch["entries"]
        entry = st.get(fp)
        if isinstance(entry, dict):
            entry = dict(entry)   # se cambia abajo: una copia (la de `_read_findings` es la de su caché)
        back = isinstance(entry, dict) and bool(entry.get("gone_at"))  # se fue y vuelve: otra vez (reinfección)
        # W12: un SUID/SGID puesto OTRA vez (otro acto de auditd sobre la misma ruta) es otra vez, aunque el barrido de
        # cada hora no haya llegado a ver que se fue entre medias
        act = (finding.get("target") or {}).get("act") if finding.get("kind") in ("suid_new", "sgid_new") else None
        again = bool(act) and isinstance(entry, dict) and not back and entry.get("act") != act
        # B97: lo que se dejó para cuando terminara una transacción de paquetes se juzga otra vez, como nuevo
        recheck = isinstance(entry, dict) and bool(entry.get("recheck_tx")) and not plan.get("recheck_tx")
        if recheck:
            entry.pop("recheck_tx", None)
        outcome["new"] = entry is None or back or again or recheck
        if back:
            outcome["reappeared"] = entry.pop("gone_at")
            entry.pop("gone_o", None)
            entry.update({k: finding[k] for k in ("detail", "item") if finding.get(k)})   # lo que vuelve es lo de ahora
        elif again:
            outcome["reappeared"] = entry.get("last_seen")
        entry = entry or {"first_seen": _base._iso(now), "seen": 0, "kind": finding.get("kind"),
                          "detail": finding.get("detail"), "set": finding.get("set"),
                          "item": finding.get("item"), "vaccine": finding.get("vaccine"),
                          "ip": (finding.get("target") or {}).get("ip"),
                          **({"human_cleared": True} if finding.get("kind") == "login_users" and accounts_lock._was_cleared(fp) else {})}
        entry["seen"] += 1
        entry["last_seen"] = _base._iso(now)
        # H5 (campo de rc3): «aceptar como normal» se proponía por barridos (el bot del señuelo, re-detectado cada hora,
        # sumaba 5.539 en pocos días) y sin mirar la gravedad. La entrada guarda en cuántos días distintos se vio y la
        # gravedad más alta con que llegó (proposals las lee)
        day = now.date().isoformat()
        new_day = entry.get("day") != day
        if new_day:
            entry["day"], entry["days"] = day, int(entry.get("days") or 0) + 1
        if _SEV_RANK.get(finding.get("sev"), -1) > _SEV_RANK.get(entry.get("sev"), -1):
            entry["sev"], new_day = finding.get("sev"), True
        if (m := blocking._obs_for(now)) is not None:
            entry["seen_o"] = m
        if plan.get("recheck_tx") and not entry.get("recheck_tx"):
            entry["recheck_tx"] = now.timestamp()
        if act:
            entry["act"] = act
        if isinstance(finding.get("engine_update"), dict):
            entry["engine_update"] = finding["engine_update"]
        if finding.get("harm") and not _only_unread(finding):   # se queda aunque el barrido siguiente ya no lo vea
            entry["harm"] = finding["harm"]
        revised = bool(burst) and not outcome["new"]
        if revised:  # el mismo incidente con el estado más reciente (lo nuevo ya lo trae `entry`)
            entry["detail"] = finding.get("detail")
            outcome["revision"] = burst.get("n")
            if burst.get("phase") in ("escalated", "closing"):
                outcome["renotify"] = burst["phase"]  # lo que el barrido siguiente avisa aunque no sea nuevo
        revised = _more_files(finding, entry, outcome) or revised

        reason = policy.protected_reason(finding, cfg) if tier == 1 else None
        if tier == 0:
            status = tr("observed and logged")
            if finding.get("engine_update") and finding.get("set"):
                status += tr(" · if legitimate:  arx accept {fp}", fp=fp)
            status += blocking.lift_proven_port(finding, now)
            if finding.get("kind") == "listen_ports" and (finding.get("provenance") or {}).get("verified") is True \
                    and entry.pop("blocked_before", None):   # what was asked when it came back is already answered
                findings_store.drop_flag(fp, "blocked_before")
                tier2.drop_pending(lambda p: tier2.pending_is(p, fp), tr("its program comes from a package"))
        elif tier == 1 and reason:
            outcome["tier"] = 0
            status = tr("protected ({reason}): observed only", reason=reason)
        elif tier == 1 and enforce and (who := _doing_by(fp)):
            # lo está haciendo otra decisión: ella lo registra y lo avisa. No se guarda nada de esta, para que el barrido
            # siguiente lo vuelva a ver entero si aquella no llega a terminar
            if actuators.stopped_unheld(finding):
                actuators.owe(finding)
            return {**outcome, "new": False, "under_way": who,
                    "status": tr("Arx is already containing this (pid {pid}): not repeated", pid=who)}
        elif tier == 1 and (blk := blocking._active_block(fp, now)):
            status = tr("already contained (active block {blk})", blk=blocking._until(blk))
            with _acting(fp):   # 04-M2: la acción, sin retener el cerrojo (cada paso toma el suyo)
                n = confinement._extend_containment(blk) if enforce else 0
            if n:
                status += tr(" · and {n} new process(es) of the same program", n=n)
            pid = (finding.get("target") or {}).get("pid")
            if enforce and (finding.get("kind") == "unexpected_exec" and pid not in actuators._contained_pids(fp)
                            or actuators.stopped_unheld(finding)):  # otro proceso del mismo hijo: también, bajo el mismo aviso
                with _acting(fp):
                    more, revert = actuators._contain_process(finding.get("target") or {}, finding)
                if revert:
                    status += f" · {more}"
        elif tier == 1 and (blk := actors.actor_covering(finding, now)):
            status = tr("already contained together with the rest of {who} ({blk})",
                        who=actors.actor_key_text(blk.get("actor")), blk=blocking._until(blk))
            if enforce:
                actors.join_covering(blk, finding)
        elif tier in (1, 2) and (exc := blocking._learned_exception(finding)):
            # E6: lo confirmaste tú como normal. Queda en el registro, sin acción ni aviso, hasta que caduque
            outcome["tier"] = 0
            outcome["learned"] = exc.get("expires")
            status = tr("matches what you confirmed as normal on {at} (until {until}): logged, no action. To undo it:  "
                        "arx ai learned --forget {bfp}", at=str(exc.get("at"))[:10], until=str(exc.get("expires"))[:10],
                        bfp=finding.get("bfp"))
        elif tier == 1 and (rev := blocking._reverted_by_you(finding)):
            # E5: lo deshiciste tú. El mismo comportamiento no se vuelve a contener solo: se vigila y se avisa
            outcome["tier"] = 0
            outcome["reverted_before"] = rev.get("at")
            status = tr("you reverted this same behavior on {at}: watching it, not acting again on my own. To have "
                        "Arx act again:  arx ai decisions --forget {bfp}", at=str(rev.get("at"))[:16],
                        bfp=finding.get("bfp"))
        elif tier == 1 and (rev := actors.released_by_you(finding)):
            outcome["tier"] = 0
            outcome["released_before"] = rev.get("at")
            status = tr("you released this on {at}, together with other things of {who}: only watching it until {until} "
                        "UTC. Anything new is contained as always", who=actors.actor_key_text(actors.actor_key(finding)),
                        at=str(rev.get("at"))[:16].replace("T", " "), until=str(rev.get("expires"))[:16].replace("T", " "))
        elif tier == 1 and enforce and finding.get("kind") in _base.NET_ORIGIN_KINDS \
                and (finding.get("target") or {}).get("ip") \
                and (entry.get("blocked_before") or netmem.repeat_ttl((finding.get("target") or {})["ip"], now) > _base.DEFAULT_TTL_MIN) \
                and not blocking.breaker_tripped(now, finding.get("sev"), finding):
            # Quien vuelve (con la misma huella tras caducar su bloqueo, o con otra: la de la fuerza bruta cambia con
            # el número de fallos) se bloquea otra vez y más tiempo, sin preguntar: es el mismo ataque (servidor
            # de pruebas, 2026-12-10). Antes quedaba como Tier 2 pendiente y sin bloqueo.
            ttl = netmem.repeat_ttl((finding.get("target") or {})["ip"], now) if finding.get("kind") in _base.ESCALATE_KINDS \
                else _base.DEFAULT_TTL_MIN
            with _acting(fp):   # 04-M2
                status, revert = netmem._net_block(finding, cfg, now, ttl)
            if revert and revert.get("existing"):
                # 07-#7: sigue bloqueada (el mismo ataque, con otra cuenta de fallos): ni ha vuelto ni es otra acción
                outcome["revert"] = revert
            elif revert:
                entry.pop("blocked_before", None)
                outcome["revert"], outcome["repeat_ttl_min"] = revert, ttl
                blocking._note_action(now, finding=finding)
                status = tr("came back: blocked again, for longer ({d}) · {done}", d=netmem._span_text(ttl), done=status)
            elif entry.get("blocked_before"):   # no se pudo bloquear (sin nft, ufw inactivo): decide una persona
                outcome["tier"] = 2
                pid = tier2._add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                          action=plan['action'])})
                outcome["pending_id"] = pid
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + f" · {status}"
        elif tier == 1 and entry.get("blocked_before") and enforce and policy._hold_worthy(finding, {"tool": "sigstop"}):
            # Volvió tras caducar su bloqueo y sigue con señales claras de daño (en pruebas, el bot siguió
            # así). Con la retención no hay bucle de bloquear y soltar: se suspende otra vez y queda retenido hasta que
            # decidas; la decisión de terminarlo queda pendiente. También lo que se escapó con una versión anterior.
            pid = tier2._add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            full = (blocking.brake_state(now, finding.get("sev"), finding) or {}).get("quota") == "total"
            with _acting(fp):   # 04-M2: con el techo del servidor lleno, en la contención de su actor
                done, revert = (actors.contain_actor(finding, cfg, now) or ("", None)) if full else \
                    tier1._execute_tier1(finding, cfg)
            if revert:
                if not full:
                    blocking._note_action(now, finding=finding)
                for b in (blocks := blocking._load_blocks()):
                    if b.get("fp") == fp and b.get("revert") == revert:   # retenido ya: no espera a otra hora
                        b["expires_at"], b["held_at"] = None, _base._iso(now)
                        b.pop("exp_o", None)
                blocking._save_blocks(blocks)
                outcome["revert"] = revert
                status = tr("came back after its block expired, with clear signs of harm: {done} · arx authorize "
                            "{pid} ends it", done=done, pid=pid)
            else:
                outcome["tier"] = 2
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + (f" · {done}" if done else "")
        elif tier == 1 and entry.get("blocked_before"):
            outcome["tier"] = 2
            pid = tier2._add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                        "or accept: arx accept {fp}", pid=pid, fp=fp)
        elif tier == 1 and not enforce:
            outcome["would_act"] = True   # W6: el informe «esto habría bloqueado hoy» lo cuenta por este campo
            status = tr("automatic proposal: enable --enforce to apply")
        elif tier == 1 and (budget := blocking.OWN_BUDGET.get(finding.get("kind"))) and \
                len(blocking.recent_actions(now, budget)) >= blocking.MAX_THROTTLES_PER_HOUR:
            status = tr("automatic slow-downs: already {n} in the last hour → observing only",
                        n=blocking.MAX_THROTTLES_PER_HOUR)
        elif tier == 1 and not blocking.OWN_BUDGET.get(finding.get("kind")) \
                and (brk := blocking.brake_state(now, finding.get("sev"), finding)) \
                and not (finding.get("target") or {}).get("stopped"):
            # lo que el vigilante ya congeló se registra igual: si no, quedaría congelado sin forma de soltarlo. H3: el
            # texto dice qué cupo se agotó (antes nombraba la IP, como si ella lo hubiera gastado). El de un actor no
            # deja de contenerlo: lo que siga haciendo va a una sola contención suya. Con el techo del servidor lleno,
            # igual, pero solo con señales inequívocas de ataque: los que ya lo gastaron no dejan suelto al siguiente
            over = None
            if brk["quota"] in ("actor", "origin", "unknown") or (brk["quota"] == "total" and actors.clear_harm(finding)):
                with _acting(fp):   # 04-M2
                    over = actors.contain_actor(finding, cfg, now)
            if over:
                status, revert = over
                status = tr("{quota}: {n} of {limit}", quota=blocking.quota_text(brk), n=brk["n"],
                            limit=brk["limit"]) + f" · {status}"
                if revert:
                    outcome["revert"] = revert
            else:
                status = tr("SAFETY BRAKE: the hourly quota of {quota} is used up ({n} of {limit}) → observing only",
                            quota=blocking.quota_text(brk), n=brk["n"], limit=brk["limit"])
        elif tier == 1:
            with _acting(fp):   # 04-M2: nft, systemctl o usermod, sin que la CLI y Telegram esperen detrás
                if finding.get("kind") in _base.NET_ORIGIN_KINDS and (finding.get("target") or {}).get("ip"):
                    status, revert = netmem._net_block(finding, cfg, now, _base.DEFAULT_TTL_MIN)
                else:
                    status, revert = tier1._execute_tier1(finding, cfg)
            if revert:
                outcome["revert"] = revert
                try:   # W11: a AbuseIPDB, solo si lo activaste (en otro hilo; nunca espera)
                    from arx.modules import intel
                    if not netmem.syn_only(finding):   # revisión D2: lo que solo tiene SYN es falsificable: no sale
                        intel.queue_report(finding)
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("response._handle", _err)
                    pass
                # lo que el vigilante ya congeló no gasta el freno: en una cadena de ataque, el cupo
                # queda para lo que aún necesita decisión (B48, prueba real F2). Tampoco lo que ya estaba bloqueado
                # (07-#7): no es una acción nueva
                if not (finding.get("target") or {}).get("stopped") and not revert.get("existing"):
                    if own := blocking.OWN_BUDGET.get(finding.get("kind")):
                        blocking._note_action(now, own, finding)
                    else:
                        blocking._note_action(now, finding=finding)
                if finding.get("set"):  # lo primero que quiere saber quien acaba de instalar algo
                    status += tr(" · if legitimate:  arx accept {fp}", fp=fp)
        elif tier == 2 and (blk := blocking._active_block(fp, now) or blocking._lock_of(finding)):
            status = tr("already authorized and active {blk}", blk=blocking._until(blk))
        elif tier == 2 and entry.get("human_cleared"):
            status = tr("you unlocked it: observed only (make it normal with: arx accept {fp})",
                        fp=fp)
        elif authorized:
            status = tr("authorized by word ✓")
        else:  # tier 2
            pid = tier2._add_pending(finding, plan)
            outcome["pending_id"] = pid
            status = tr("PENDING (id {pid}): authorize with: arx authorize {pid}", pid=pid)
        if not outcome.get("revert") and not authorized and actuators.stopped_unheld(finding):
            # lo paró un vigilante en el acto: o queda apuntado con lo que lo suelta (se contiene o espera tu decisión), o sigue
            acting = outcome["tier"] == 1 and not outcome.get("would_act")
            with _acting(fp):
                if outcome.get("pending_id") or acting and not actuators._spared(finding["target"].get("pid")):
                    more, revert = actuators._contain_process(finding["target"], finding)
                    if revert:
                        outcome["revert"] = revert
                        status += f" · {more}"
                    else:
                        actuators.owe(finding)
                        status += tr(" · it stays stopped: Arx writes it down as soon as it can, with what releases it")
                elif actuators.let_go(finding):
                    status += tr(" · it had been stopped on the spot: released, it goes on")
        if outcome.get("revert") and findings_store.decided_since(fp):
            # 0.1.3: accepted while Arx was acting, with the lock released: what was just registered is lifted. From here
            # to the end the lock is kept, so an acceptance that comes later finds the block and lifts it itself
            tier2.forget(fp)
            if not blocking._active_block(fp, now):   # an account lock is not lifted here: that is `arx unlock`
                if outcome.pop("revert").get("existing"):   # what another finding contained is not touched
                    status = tr("already accepted while this sweep was under way: nothing to do")
                else:
                    _base.record({"kind": "block_lifted", "detail": finding.get("detail"), "by": "accepted", "fp": fp})
                    status = tr("accepted while Arx was containing it: the containment was lifted")
                return {**outcome, "tier": 0, "new": False, "status": status}
        outcome["status"] = status
        if outcome["new"] or "_actor" in finding:   # quién lo provocó: el gasto de la IA y los avisos se reparten por él
            outcome["actor"] = actors.actor_spender(finding)
        rv = outcome.get("revert") if isinstance(outcome.get("revert"), dict) else {}
        if rv.get("existing") and finding.get("kind") in ALREADY_BLOCKED_MED and outcome.get("sev") == "high":
            # H19 (campo rc3): el escaneo o la fuerza bruta de una IP que ya estaba bloqueada (unos 130 altos al día en
            # el servidor de pruebas) no es una amenaza nueva: medio. Se apunta la gravedad del hallazgo.
            # M6 (revisión): la fuerza bruta solo si el bloqueo es reciente (lo leído puede ser de antes de él); si la
            # IP sigue fallando mucho después de bloquearla, se queda en alto y se dice cuánto lleva bloqueada. Un
            # escaneo se ve en paquetes ya descartados: siempre medio
            age = _block_age(str(rv.get("ip") or (finding.get("target") or {}).get("ip") or ""), now)
            if finding.get("kind") == "port_scan" or (age is not None and age <= BLOCK_LAG_S):
                outcome["sev"], outcome["sev_found"] = "med", "high"
                finding["sev"] = "med"   # y así lo ven el aviso, la consola y la IA que vienen detrás (guard)
            else:
                status += (tr(" · it keeps failing with the block in place: high") if age is None else
                           tr(" · it keeps failing with the block in place ({m} min): high", m=int(age // 60)))
                outcome["status"] = status

        changed = entry.get("status") != status
        entry["status"] = status
        st[fp] = entry
        if outcome["new"] or changed or revised or new_day or \
                findings_store._mono() - findings_store._seen_flushed[0] >= findings_store.SEEN_FLUSH_S:
            prior = findings_store._pending_seen.pop(fp, None)  # lo que este hallazgo llevaba sin volcar, a su cuenta (con la hora de ahora)
            if prior:
                entry["seen"] += prior["n"]
            if batch["depth"]:   # 04-M3: una escritura por barrido, al cerrar el lote
                was = batch["entries"].get(fp)
                batch["entries"][fp] = (entry, was[1] if was else on_disk)
            else:
                # releyendo (04-M2): mientras se actuaba, con el cerrojo suelto, otro proceso pudo cambiar el fichero
                findings_store._flush_batch({fp: (entry, on_disk)})
        else:  # un hallazgo conocido, con el mismo estado: una vista más, sin tocar el disco
            p = findings_store._pending_seen.setdefault(fp, {"n": 0, "last": entry["last_seen"]})
            p["n"] += 1
            p["last"], p["o"] = entry["last_seen"], entry.get("seen_o")
    if outcome["new"] or changed or revised:  # registrar solo lo nuevo o lo que cambia, no cada barrido
        from arx.modules import explain  # M1: evidencia y acciones del incidente (campos opcionales)
        inc = {"kind": "incident", **outcome}
        try:  # E6: la huella del comportamiento tal como se vio, para `arx ai learned add` (no la rehace después)
            from arx.ai import fingerprint as bfp
            beh = bfp.behavior_of(finding)
            inc["bfp"], inc["bfp_parts"] = beh["fp"], beh["parts"]
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("response._handle", _err)
            pass
        if (ev := explain.evidence_of(finding)):
            inc["evidence"] = ev
        if (acts := explain.actions_for(inc)):
            inc["actions"] = acts
        _base.record(explain.cap_incident(inc))
    return outcome
