"""Arx · cloudid: la prueba de instancia que firma el proveedor de la nube (rc12, nodo verificado).

Solo con `network.participate` y desde el hilo de la red (nunca en el barrido). Habla únicamente con el servidor de
metadatos de la propia máquina (169.254.169.254, sin proxies ni redirecciones, 1,5 s como mucho):

  · Google Cloud: un token de identidad (JWT firmado por Google) con destinatario «arx-network:<red>:<llave del
    nodo>» y format=full (zona e id de instancia). Vale una hora y solo para este nodo.
  · AWS (IMDSv2): el documento de identidad de la instancia y su firma base64.

Lo que se obtiene se cifra para la autoridad de la red (sealbox.seal_to) antes de salir: el relevo de Cloudflare no
lo ve. La autoridad guarda solo el proveedor, el país y un resumen del id de la instancia. En un servidor que no es de
esos proveedores (Hetzner, OVH, uno propio) no hay nada que obtener: el nodo sigue siendo un nodo normal.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from arx import attest

METADATA = "http://169.254.169.254"
TIMEOUT_S = 1.5
MAX_BODY = 8192


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


# sin proxies: una variable http_proxy del entorno no puede desviar la petición (ni recibir el token)
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _req(method: str, path: str, headers: dict, opener=None, timeout: float = TIMEOUT_S,
         want_header: tuple[str, str] | None = None) -> bytes | None:
    """El cuerpo de un 200 del servidor de metadatos, o None. Nunca lanza."""
    req = urllib.request.Request(METADATA + path, method=method, headers=headers,
                                 data=b"" if method == "PUT" else None)
    try:
        with (opener or _OPENER).open(req, timeout=timeout) as r:   # noqa: S310 - solo 169.254.169.254
            if getattr(r, "status", 200) != 200:
                return None
            if want_header and (r.headers.get(want_header[0]) or "") != want_header[1]:
                return None
            body = r.read(MAX_BODY + 1)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None
    return body if len(body) <= MAX_BODY else None


def gcp(net: str, node: str, opener=None) -> dict | None:
    q = urllib.parse.urlencode({"audience": attest.audience(net, node), "format": "full"})
    body = _req("GET", f"/computeMetadata/v1/instance/service-accounts/default/identity?{q}",
                {"Metadata-Flavor": "Google"}, opener, want_header=("Metadata-Flavor", "Google"))
    if not body or body.count(b".") != 2 or len(body) > attest.TOKEN_MAX_BYTES:
        return None
    try:
        return {"p": "gcp", "t": body.decode("ascii").strip()}
    except UnicodeDecodeError:
        return None


def aws(opener=None) -> dict | None:
    token = _req("PUT", "/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "60"}, opener)
    if not token or len(token) > 512:
        return None
    try:
        h = {"X-aws-ec2-metadata-token": token.decode("ascii").strip()}
    except UnicodeDecodeError:
        return None
    doc = _req("GET", "/latest/dynamic/instance-identity/document", h, opener)
    sig = _req("GET", "/latest/dynamic/instance-identity/signature", h, opener)
    if not doc or not sig:
        return None
    try:
        fields = json.loads(doc)
        text, signature = doc.decode("utf-8"), sig.decode("ascii").strip()
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(fields, dict) or not isinstance(fields.get("region"), str) \
            or not isinstance(fields.get("instanceId"), str):
        return None
    return {"p": "aws", "doc": text, "sig": signature}


def fetch(net: str, node: str, hint: str | None = None, opener=None) -> dict | None:
    """La prueba de esta máquina, o None si su proveedor no la firma. `hint`: el proveedor de la vez anterior."""
    order = ("aws", "gcp") if hint == "aws" else ("gcp", "aws")
    for p in order:
        got = gcp(net, node, opener) if p == "gcp" else aws(opener)
        if got:
            return got
    return None
