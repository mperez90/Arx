"""Arx · extanchor: el registro de incidentes, anclado fuera desde el primer minuto (0.1.2 · lim-confianza, L3-2).

Qué asegura: que lo escrito antes de emparejar un testigo también se puede comprobar. La cadena nace con un sello PÚBLICO
(logchain: una llave Ed25519 que avanza y certifica cada época cerrada) y su pública inicial (pk0) sale del servidor en
cuanto existe:

  · «genesis»: id de la cadena, pk0, su primera línea; el relevo de la red de Arx (Worker) la guarda la primera vez y
    nunca la cambia, con SU hora de llegada (no la del servidor);
  · «checkpoint» cada 6 h si hubo líneas, y a los 10 min tras algo grave (revisión, punto 7 c): (seq, cabeza) del
    último CERTIFICADO de época (revisión A6/C1: así el testigo los coteja uno a uno con el esqueleto firmado). Solo
    crecen: un registro recortado o devuelto atrás no casa.

Con eso, cualquiera (un testigo emparejado tarde, una auditoría, `arx log verify --public`) comprueba todo lo
certificado desde el primer minuto sin fiarse del servidor. El relevo no guarda la IP; lo publicado son resúmenes
(nada del contenido del registro) y la llave de red del nodo, que ya es pseudónima.

Se puede apagar (`log.public_anchor false`): entonces lo dice `arx doctor` y el ancla queda en manos del testigo y de
lo que apuntes tú (`arx log anchor --public`). Sin red, se reintenta con espera creciente; nada de esto frena al
guardián (va en su hilo).

0.1.3: por el mismo sitio, y con la misma opción, va el latido de vida (life.py): cada 15 min (lo que diga el relevo) y al
momento tras algo grave, la marca de la llave que solo está en la memoria de Arx. El relevo la juzga, guarda lo que vio y
avisa por el canal que el dueño le dio (`arx witness alerts`); al volver, el servidor lee lo que vio de él.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import secrets
import threading
import time

from arx import config, consensus
from arx.modules import logchain

STATE = "extanchor.json"
CHECKPOINT_EVERY_S = 6 * 3600
HOT_CHECKPOINT_S = 600         # tras un certificado por algo grave (lo que el relevo admite: un punto cada 10 min)
BACKOFF_MAX_S = 86400
TIMEOUT_S = 15
PULSE_S = 900                  # cada cuánto va el latido de vida mientras el relevo no diga otra cosa
PULSE_MAX_S = 6 * 3600
HOT_PULSE_S = 300              # tras algo grave, lo más seguido que se adelanta
LEAVE_TIMEOUT_S = 3
LEAVE_LOCK_S = 1.0


def settings(cfg: dict | None) -> dict:
    lg = (cfg or {}).get("log") if isinstance((cfg or {}).get("log"), dict) else {}
    from arx.modules import peers
    p = peers.settings(cfg)
    return {"enabled": lg.get("public_anchor", True) is not False, "worker": p["worker"], "net": p["net"]}


def _path():
    return config.state_dir() / STATE


def load() -> dict:
    d = config.read_json(_path(), {})
    return d if isinstance(d, dict) else {}


def _save(d: dict) -> None:
    config.write_json(_path(), d)


def due(cfg: dict | None = None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    s = settings(cfg if cfg is not None else config.load_config())
    if not s["enabled"]:
        return False
    st = load()
    if now < float(st.get("next_try") or 0):
        return False
    pub = logchain.public_anchor()
    if not pub:
        return False
    if (st.get("genesis") or {}).get("chain") != pub.get("id"):
        return True
    cert = logchain.last_cert()
    last = st.get("point") or {}
    if not cert or cert.get("seq", -1) <= int(last.get("seq", -1)):
        return False
    return now - float(last.get("at") or 0) >= (HOT_CHECKPOINT_S if cert.get("hot") else CHECKPOINT_EVERY_S)


OFFERS_S = 5                   # lo que `arx setup` espera al relevo para saber qué ofrece


def _post(url: str, body: dict, timeout: int = TIMEOUT_S) -> tuple[int, dict]:
    from arx.modules import peers
    return peers._http_post(url, body, timeout=timeout)


def publish(cfg: dict | None = None, now: float | None = None, post=None) -> dict:
    """Una vuelta: la genesis si falta, o un punto de control si toca. Devuelve lo que pasó. Nunca lanza."""
    now = time.time() if now is None else now
    cfg = cfg if cfg is not None else config.load_config()
    s = settings(cfg)
    if not s["enabled"]:
        return {"ok": False, "why": "disabled"}
    pub = logchain.public_anchor()
    if not pub:
        return {"ok": False, "why": "no public seal yet"}
    st = load()
    try:
        node = consensus.node_public()
    except Exception:  # noqa: BLE001 - 0.1.2 (gatesign): el gate no contesta; se reintenta
        return {"ok": False, "why": "no node key"}
    genesis_done = (st.get("genesis") or {}).get("chain") == pub["id"]
    if not genesis_done:
        obj = {"ctx": "arx-anchor-v1", "net": s["net"], "node": node, "at": int(now), "chain": pub["id"],
               "kind": "genesis", "seq": int(pub.get("pk0_seq") or 0), "head": pub.get("pk0_head") or "",
               "pk": pub["pk0"]}
    else:
        cert = logchain.last_cert()
        if not cert:
            return {"ok": False, "why": "no certificate yet"}
        obj = {"ctx": "arx-anchor-v1", "net": s["net"], "node": node, "at": int(now), "chain": pub["id"],
               "kind": "checkpoint", "seq": int(cert["seq"]), "head": cert["head"]}
    try:
        body = {"node": node, **consensus.node_seal(obj)}
    except Exception:  # noqa: BLE001 - sin firma (el gate no contesta): se reintenta
        return {"ok": False, "why": "not signed"}
    try:
        status, out = (post or _post)(f"{s['worker']}/anchor", body)
    except Exception as e:  # noqa: BLE001 - sin red no pasa nada: se reintenta
        status, out = 0, {"error": type(e).__name__}
    with config.locked("extanchor"):
        st = load()
        if 200 <= status < 300:
            if obj["kind"] == "genesis":
                st["genesis"] = {"chain": pub["id"], "pk0": pub["pk0"], "rx_at": out.get("rx_at"), "at": int(now)}
            else:
                st["point"] = {"seq": obj["seq"], "head": obj["head"], "rx_at": out.get("rx_at"), "at": int(now)}
            st.pop("fails", None)
            st.pop("next_try", None)
            st.pop("last_error", None)
        elif status == 409 and obj["kind"] == "genesis":
            # otra pk0 para este id: alguien registró antes otra (o se reutilizó un id): se dice, no se insiste
            st["conflict"] = {"chain": pub["id"], "at": int(now)}
            st["next_try"] = now + BACKOFF_MAX_S
        elif status == 409:   # el punto ya estaba (o uno posterior): se da por anclado
            st["point"] = {"seq": obj["seq"], "head": obj["head"], "at": int(now)}
        else:
            fails = int(st.get("fails") or 0) + 1
            st["fails"] = fails
            st["last_error"] = out.get("error") or status
            st["next_try"] = now + min(BACKOFF_MAX_S, 60 * 2 ** min(fails, 12))
        _save(st)
    return {"ok": 200 <= status < 300, "status": status, "kind": obj["kind"]}


def status(cfg: dict | None = None) -> dict:
    """Para `arx doctor` y `arx log`: si la pública del sello está fuera y desde cuándo."""
    s = settings(cfg if cfg is not None else config.load_config())
    pub = logchain.public_anchor()
    st = load()
    g = st.get("genesis") or {}
    return {"enabled": s["enabled"], "public": pub, "anchored": bool(pub) and g.get("chain") == pub.get("id"),
            "rx_at": g.get("rx_at"), "point": st.get("point"), "conflict": st.get("conflict"),
            "fails": st.get("fails", 0), "last_error": st.get("last_error"),
            "life": {k: v for k, v in (st.get("life") or {}).items() if k in ("at", "alerts", "error")}}


# ── el latido de vida (0.1.3) ────────────────────────────────────────────────
# el próximo, en el reloj que no salta; de este proceso (el guardián)
_pulse: dict = {"next": 0.0, "last": None, "hot": None, "fails": 0, "skew": 0, "off": False}   # off: ya se despidió
_plock = threading.Lock()


def _mono() -> float:
    return time.monotonic()


def _hot_seq() -> int | None:
    cert = logchain.last_cert()
    return int(cert["seq"]) if cert and cert.get("hot") and type(cert.get("seq")) is int else None


def pulse_due(cfg: dict | None = None) -> bool:
    now = _mono()
    if not settings(cfg if cfg is not None else config.load_config())["enabled"]:
        if _pulse["off"] or (_pulse["fails"] and now < _pulse["next"]):
            return False
        _pulse["off"] = not _to_say_off()       # el relevo lo esperaba: una llamada más, para decirle que es la última
        return not _pulse["off"]
    if _pulse["off"]:
        _pulse.update(off=False, next=0.0)
    if now >= _pulse["next"]:
        return True
    if _pulse["last"] is None or _pulse["fails"] or now - _pulse["last"] < HOT_PULSE_S:
        return False
    hot = _hot_seq()
    return hot is not None and hot != _pulse["hot"]


def _to_say_off() -> bool:
    st = load().get("life")
    return isinstance(st, dict) and bool(st.get("at")) and st.get("off") is not True


def _said_off(sealed: dict) -> bool:
    """¿Lleva la marca el motivo? El gate solo lo pone cuando la configuración que él tiene por buena ya lo dice."""
    try:
        return json.loads(base64.b64decode(sealed["payload"]))["life"]["away"]["why"] == "optout"
    except (KeyError, TypeError, ValueError):
        return False


def _life_body(s: dict, st: dict, node: str, leaving: str | None) -> dict:
    from arx.modules import life
    ask = {"to": life.RELAY, "nonce": st.get("nonce") or "", "since": st.get("since") if type(st.get("since")) is int
           else -1, **({"leaving": leaving} if leaving else {})}
    obj = {"ctx": life.CTX, "net": s["net"], "node": node, "at": int(time.time() + _pulse["skew"]),
           "ack": st.get("ack") if type(st.get("ack")) is int else 0,
           "read": hashlib.sha256(st["key"].encode()).hexdigest(), "ask": ask}
    if consensus._gate_holds():
        life.handover()
    else:
        obj = life.dress(obj, leaving)
    return {"node": node, **consensus.node_seal(obj)}


def _heard(out: dict, node: str) -> list:
    """Lo que contestó el relevo, guardado: su reto, la vida que conoce y lo que vio. Devuelve lo que vio."""
    with config.locked("extanchor"):
        d = load()
        st = d.get("life") if isinstance(d.get("life"), dict) else {}
        st.update(node=node, at=int(time.time()), alerts=out.get("alerts") is True)
        if isinstance(out.get("nonce"), str) and re.fullmatch(r"[0-9a-f]{0,32}", out["nonce"]):
            st["nonce"] = out["nonce"]
        if type(out.get("n")) is int:
            st["since"] = out["n"]
        st.pop("error", None)
        st.pop("off", None)
        d["life"] = st
        _save(d)
    return [e for e in out.get("saw") or [] if isinstance(e, dict)][:32] if isinstance(out.get("saw"), list) else []


def _ack(last: int) -> None:
    with config.locked("extanchor"):
        d = load()
        if isinstance(d.get("life"), dict):
            d["life"]["ack"] = last
            _save(d)


def _life_state(node: str) -> dict:
    """El estado del latido, con su clave de consulta (la crea la primera vez). Otra llave en el disco empieza de nuevo la
    cuenta, con la misma clave de consulta."""
    with config.locked("extanchor"):
        d = load()
        st = d.get("life") if isinstance(d.get("life"), dict) else {}
        if not re.fullmatch(r"[0-9a-f]{64}", str(st.get("key") or "")):
            st["key"] = secrets.token_hex(32)
        if st.get("node") != node:
            st = {"key": st["key"], "node": node}
        if d.get("life") != st:
            d["life"] = st
            _save(d)
        return dict(st)


def pulse(cfg: dict | None = None, leaving: str | None = None, post=None, tell=None) -> dict:
    """Un latido de vida al relevo (`leaving`: el guardián se va, y por qué). Devuelve lo que pasó. Nunca lanza por la
    red ni por el gate."""
    from arx.modules import life
    cfg = cfg if cfg is not None else config.load_config()
    s = settings(cfg)
    if not s["enabled"]:
        if leaving or not _to_say_off():
            return {"ok": False, "why": "disabled"}
        leaving = "optout"
    going = leaving not in (None, "optout")
    post = post or _post
    if not _plock.acquire(timeout=LEAVE_LOCK_S if going else 0):
        return {"ok": False, "why": "busy"}          # otro latido en curso, esperando a la red
    try:
        hot = _hot_seq()
        status, out, known = 0, {}, False
        try:
            node = consensus.node_public()
            for _ in range(3):
                st = _life_state(node)
                known = bool(st.get("nonce"))
                body = _life_body(s, st, node, leaving)
                if leaving == "optout" and not _said_off(body):
                    status, out = 0, {"error": "the gate does not have it off yet"}
                    break
                status, out = post(f"{s['worker']}/life", body)
                if status == 401 and type(out.get("server_time")) is int:
                    _pulse["skew"] = out["server_time"] - int(time.time())   # el reloj de aquí no es el suyo
                    continue
                if not 200 <= status < 300:
                    break
                saw = _heard(out, node)
                if known and not going and leaving is None and out.get("again") is not True:
                    from arx.modules import bootclock
                    bootclock.outside("relay", saw)
                if saw and not going:
                    (tell or life.tell)(saw, relay_name())
                if type(out.get("last")) is int and not going:   # al irse no hay tiempo de decirlo: lo dice el siguiente
                    _ack(out["last"])
                if out.get("again") is not True:
                    break
        except Exception as e:  # noqa: BLE001 - sin red, o sin firma del gate: se reintenta
            status, out = 0, {"error": str(getattr(e, "why", None) or type(e).__name__)[:80]}
        ok = 200 <= status < 300 and out.get("again") is not True
        now = _mono()
        if ok:
            every = out.get("every") if type(out.get("every")) is int else PULSE_S
            wait = min(max(every, 60), PULSE_MAX_S)
            _pulse.update(fails=0, last=now, hot=hot)
        elif status == 404:                 # un relevo de antes, que aún no juzga vidas
            wait = PULSE_MAX_S
        else:
            _pulse["fails"] += 1
            wait = min(PULSE_S, 30 * 2 ** min(_pulse["fails"], 6))
        if status == 429:                   # no todos los servidores a la vez; un alta (su cupo es del día), cada vez
            if not known:                   # más tarde. A quien ya conoce el relevo lo espera a su hora
                wait = min(PULSE_MAX_S, PULSE_S * 2 ** min(_pulse["fails"], 5))
            wait *= random.uniform(0.5, 1)
        _pulse["next"] = now + wait * random.uniform(0.97, 1.03)
        if leaving == "optout" and (ok or status == 404):
            _pulse["off"] = True
            with config.locked("extanchor"):
                d = load()
                d["life"] = {**(d.get("life") or {}), "off": True}
                _save(d)
        if not ok:
            with config.locked("extanchor"):
                d = load()
                d["life"] = {**(d.get("life") or {}), "error": str(out.get("error") or status)[:80]}
                _save(d)
        return {"ok": ok, "status": status, "saw": len(out.get("saw") or []) if ok else 0}
    finally:
        _plock.release()


def relay_name() -> str:
    from arx.i18n import tr
    return tr("the Arx network relay")


def leave(why: str) -> None:
    """El guardián se va: el motivo, primero al gate (o a su propio disco), y después el último latido. Con su propio
    tope: no retrasa la salida."""
    from arx.modules import gatesign, vitals
    try:
        gatesign.say_leaving(why)
    except Exception as err:  # noqa: BLE001 - irse no espera a esto
        vitals.swallowed("extanchor.leave", err)
    if _pulse["last"] is None:              # nunca llegó a hablar con el relevo: no hay a quién decírselo
        return
    try:
        pulse(leaving=why, post=lambda url, body: _post(url, body, LEAVE_TIMEOUT_S))
    except Exception as err:  # noqa: BLE001 - irse no espera a esto
        vitals.swallowed("extanchor.leave", err)


def work_due(cfg: dict | None = None, now: float | None = None) -> bool:
    return due(cfg, now) or pulse_due(cfg)


def work_safely() -> None:
    """Lo que toque con el relevo, en un hilo: la genesis o un punto, y el latido de vida."""
    from arx.modules import vitals
    try:
        cfg = config.load_config()
        if due(cfg):
            publish(cfg)
        if pulse_due(cfg):
            pulse(cfg)
    except Exception as err:  # noqa: BLE001 - se reintenta en la vuelta siguiente
        vitals.swallowed("extanchor.work_safely", err)


# ── a quién avisa el relevo, y lo que vio (`arx witness alerts` y `arx witness life`) ──
def alerts(op: str, post=None, **fields) -> tuple[int, dict]:
    """Una orden de la cuenta sobre el canal de avisos, firmada con la llave de red."""
    from arx.modules import life
    s = settings(config.load_config())
    if not s["enabled"]:
        return 0, {"error": "disabled"}
    try:
        node = consensus.node_public()
        at = int(time.time())
        for left in (1, 0):
            obj = {"ctx": life.ALERTS_CTX, "net": s["net"], "node": node, "at": at, "op": op, **fields}
            status, out = (post or _post)(f"{s['worker']}/alerts", {"node": node, **consensus.node_seal(obj)})
            if not left or status != 401 or type(out.get("server_time")) is not int:
                return status, out
            at = out["server_time"]            # el reloj de aquí no es el suyo
    except Exception as e:  # noqa: BLE001 - sin red, o el gate no lo firma
        return 0, {"error": str(getattr(e, "why", None) or type(e).__name__)[:80]}


def offers(get=None) -> dict | None:
    """Qué canales de aviso da el relevo ({alerts, telegram}); None si no contesta o su uso está apagado."""
    from arx.modules import peers
    s = settings(config.load_config())
    if not s["enabled"]:
        return None
    try:
        out = json.loads((get or peers._http_get)(f"{s['worker']}/life", timeout=OFFERS_S))
    except Exception:  # noqa: BLE001 - sin red
        return None
    return {k: out.get(k) is True for k in ("alerts", "telegram")} if isinstance(out, dict) else None


def link() -> str | None:
    """Con qué se pregunta por este servidor desde otro: su llave de red y su clave de consulta."""
    st = load().get("life") or {}
    return f"{st['node']}.{st['key']}" if st.get("node") and st.get("key") and st.get("at") else None


def view(which: str | None = None, post=None) -> tuple[int, dict]:
    """Lo que el relevo vio de un servidor (`which`: su enlace; sin él, este)."""
    m = re.fullmatch(r"([0-9a-f]{64})\.([0-9a-f]{64})", str(which or link() or "").strip())
    if m is None:
        return 0, {"error": "link"}
    s = settings(config.load_config())
    try:
        return (post or _post)(f"{s['worker']}/life/view", {"node": m[1], "key": m[2]})
    except Exception as e:  # noqa: BLE001
        return 0, {"error": type(e).__name__}
