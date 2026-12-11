"""Arx · netreport — el informe de un bloqueo para la red de Arx: qué fue, sin nada del servidor (rc10, rc11).

Un bloqueo puede quedar (1) sin plazo esperando tu decisión, (2) permanente por tu orden, o (3) permanente y, además,
avisado a la red de Arx. El informe es pequeño y no lleva nada de tu servidor: ni nombres de máquina, ni cuentas, ni
rutas, ni texto libre. Solo la dirección (y puerto o red), el tipo (el C2 de una intrusión confirmada, su origen, un
reincidente), las técnicas ATT&CK, cuándo empezó y los sha256 de lo que quedó en cuarentena por esa intrusión.

Desde rc11 lo envía `peers` (la red por pares: la IA de este host lo revisa, lo firma, y un jurado sorteado de otros
Arx lo valida antes de que nadie lo aplique). Aquí queda cómo se arma y cómo se enseña antes de enviarlo.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json

from arx import __version__
from arx.i18n import tr

_KIND = {"nft_c2": "c2", "nft_ip": "origin", "ufw_ip": "origin", "nft_net": "network"}
_TACTICS = {"c2": ["TA0011", "T1071"], "origin": ["TA0001", "T1110", "T1078"], "network": ["TA0001", "T1110"]}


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


def preview_text(reports: list[dict]) -> str:
    if not reports:
        return tr("Nothing to share: only public addresses of an intrusion or a repeat offender can be reported.")
    return tr("This is exactly what would be sent to the Arx network (nothing else from your server):") + "\n" + \
        json.dumps(reports, indent=1, ensure_ascii=False)
