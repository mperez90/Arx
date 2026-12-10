"""Arx · netreport — «banear y avisar a la red»: el tercer estado de un bloqueo sin plazo (rc10)

Mauricio, 10-dic: un bloqueo puede quedar (1) sin plazo esperando tu decisión, (2) permanente por tu orden, o (3)
permanente y, además, avisado a los demás Arx con su informe (qué pasó, por qué se bloqueó), para que cada uno decida si
lo bloquea por prevención (antes de verlo) o como corrección (al verlo).

El informe es pequeño y no lleva nada de tu servidor: ni nombres de máquina, ni cuentas, ni rutas, ni texto libre.
Solo la dirección (y puerto o red), el tipo de lo que fue (el C2 de una intrusión confirmada, su origen, un reincidente),
las técnicas ATT&CK, cuándo empezó y los sha256 de lo que quedó en cuarentena por esa intrusión. Lo ves antes de enviar
(`arx blocks share <ref> --preview`). Se manda a la red de Arx (`network.reports_url`), que publica, firmado por el canal
de vacunas, lo que confirman al menos dos Arx distintos o un señuelo. Sin red, queda en cola y se reintenta.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import time
import urllib.request

from arx import __version__, config
from arx.i18n import tr

REPORTS_URL = "https://telemetry.adsyslabs.com/reports/v1"
RETRY_S = 6 * 3600
MAX_QUEUE = 200
_KIND = {"nft_c2": "c2", "nft_ip": "origin", "ufw_ip": "origin", "nft_net": "network"}
_TACTICS = {"c2": ["TA0011", "T1071"], "origin": ["TA0001", "T1110", "T1078"], "network": ["TA0001", "T1110"]}


def _queue_path():
    return config.state_dir() / "network_reports.json"


def build(block: dict) -> dict | None:
    """El informe de un bloqueo (o None si no es algo que se pueda compartir: una dirección privada, una cuenta)."""
    rv = block.get("revert") if isinstance(block.get("revert"), dict) else {}
    kind = _KIND.get(str(rv.get("tool")))
    if not kind:
        return None
    rep = {"v": 1, "kind": kind, "arx": __version__, "decided": "operator",
           "since": str(block.get("applied_at") or "")[:19], "tactics": _TACTICS[kind]}
    if kind == "network":
        try:
            net = ipaddress.ip_network(str(rv.get("net")), strict=True)
        except ValueError:
            return None
        if not net.is_global:
            return None
        rep["net"] = str(net)
    else:
        try:
            addr = ipaddress.ip_address(str(rv.get("ip")))
        except ValueError:
            return None
        if not addr.is_global:
            return None
        rep["ip"] = str(addr)
        if kind == "c2" and isinstance(rv.get("port"), int):
            rep["port"] = rv["port"]
    rep["reason"] = ("confirmed_intrusion_c2" if kind == "c2" else
                     "confirmed_intrusion_origin" if block.get("origin_of") or str(block.get("group") or "").startswith(
                         "intrusion:") else "repeat_offender")
    hashes = _quarantine_hashes(str(block.get("group") or ""))
    if hashes:
        rep["sha256"] = hashes
    rep["id"] = hashlib.sha256(json.dumps({k: rep.get(k) for k in ("kind", "ip", "port", "net")},
                                          sort_keys=True).encode()).hexdigest()[:16]
    return rep


def _quarantine_hashes(group: str) -> list[str]:
    """Los sha256 de lo que se puso en cuarentena por esa intrusión (los programas del atacante), como mucho 10."""
    if not group.startswith("intrusion:"):
        return []
    try:
        from arx.modules import response
        items = response.list_quarantine()
    except Exception:  # noqa: BLE001
        return []
    out = []
    for q in items:
        h = str(q.get("sha256") or "")
        # solo lo que la contención de ESA intrusión puso en cuarentena (etiquetado al ponerlo): nada más del
        # servidor (revisión de rc10: sin etiqueta, cualquier fichero en cuarentena salía como herramienta del atacante)
        if q.get("bfp") == group and len(h) == 64 and all(c in "0123456789abcdef" for c in h):
            out.append(h)
    return sorted(set(out))[:10]


def queue(reports: list[dict]) -> int:
    """A la cola de envío (sin repetir el mismo destino). Devuelve cuántos nuevos."""
    with config.locked("netreport"):
        cur = list(config.read_json(_queue_path(), []) or [])
        have = {r.get("id") for r in cur}
        new = [r for r in reports if r and r.get("id") not in have]
        cur = (cur + [{**r, "queued_at": time.time()} for r in new])[-MAX_QUEUE:]
        config.write_json(_queue_path(), cur)
    return len(new)


def pending() -> list[dict]:
    return list(config.read_json(_queue_path(), []) or [])


def settings(cfg: dict | None) -> dict:
    n = (cfg or {}).get("network") if isinstance((cfg or {}).get("network"), dict) else {}
    return {"url": str(n.get("reports_url") or REPORTS_URL), "enabled": n.get("reports", True) is not False}


def send_due(cfg: dict | None, now: float | None = None, post=None) -> dict:
    """Envía lo que haya en cola (si toca: cada RETRY_S tras un fallo). Lo aceptado sale de la cola."""
    s = settings(cfg)
    now = time.time() if now is None else now
    items = pending()
    if not items or not s["enabled"]:
        return {"sent": 0, "left": len(items)}
    st = config.read_json(config.state_dir() / "network_reports_state.json", {}) or {}
    if now - float(st.get("failed_at") or 0) < RETRY_S:
        return {"sent": 0, "left": len(items)}
    post = post or _post
    sent = []
    for r in items:
        body = {k: v for k, v in r.items() if k != "queued_at"}
        try:
            ok = post(s["url"], body)
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            config.write_json(config.state_dir() / "network_reports_state.json", {"failed_at": now})
            break
        sent.append(r.get("id"))
    if sent:
        with config.locked("netreport"):
            left = [r for r in pending() if r.get("id") not in sent]
            config.write_json(_queue_path(), left)
    return {"sent": len(sent), "left": len(items) - len(sent)}


def _post(url: str, body: dict) -> bool:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"})
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 - URL de configuración (fija por defecto)
        return 200 <= r.status < 300


def preview_text(reports: list[dict]) -> str:
    if not reports:
        return tr("Nothing to share: only public addresses of an intrusion or a repeat offender can be reported.")
    return tr("This is exactly what would be sent to the Arx network (nothing else from your server):") + "\n" + \
        json.dumps(reports, indent=1, ensure_ascii=False)
