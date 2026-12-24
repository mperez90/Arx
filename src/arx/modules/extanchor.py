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
"""
from __future__ import annotations

import time

from arx import config, consensus
from arx.modules import logchain

STATE = "extanchor.json"
CHECKPOINT_EVERY_S = 6 * 3600
HOT_CHECKPOINT_S = 600         # tras un certificado por algo grave (lo que el relevo admite: un punto cada 10 min)
BACKOFF_MAX_S = 86400
TIMEOUT_S = 15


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


def _post(url: str, body: dict) -> tuple[int, dict]:
    from arx.modules import peers
    return peers._http_post(url, body, timeout=TIMEOUT_S)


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


def publish_safely() -> None:
    try:
        publish()
    except Exception:  # noqa: BLE001
        pass


def status(cfg: dict | None = None) -> dict:
    """Para `arx doctor` y `arx log`: si la pública del sello está fuera y desde cuándo."""
    s = settings(cfg if cfg is not None else config.load_config())
    pub = logchain.public_anchor()
    st = load()
    g = st.get("genesis") or {}
    return {"enabled": s["enabled"], "public": pub, "anchored": bool(pub) and g.get("chain") == pub.get("id"),
            "rx_at": g.get("rx_at"), "point": st.get("point"), "conflict": st.get("conflict"),
            "fails": st.get("fails", 0), "last_error": st.get("last_error")}
