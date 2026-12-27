"""Arx · cloudid: la prueba de instancia que firma el proveedor de la nube o, si no firma ninguna, el TPM de la máquina.

Solo con `network.participate` y desde el hilo de la red (nunca en el barrido). Habla con el servidor de metadatos de
la propia máquina (169.254.169.254; en Alibaba Cloud, 100.100.100.200), sin proxies ni redirecciones y 1,5 s como mucho:

  · Google Cloud: un token de identidad (JWT firmado por Google) con destinatario «arx-network:<red>:<llave del
    nodo>» y format=full (zona e id de instancia). Vale una hora y solo para este nodo.
  · AWS (IMDSv2): el documento de identidad de la instancia y su firma base64.
  · Azure: el documento atestado, con un número que sale de esta red, este nodo y este latido.
  · Alibaba Cloud: el documento de identidad firmado, con una audiencia que sale de lo mismo.
  · Oracle Cloud: el certificado de la instancia y una firma hecha aquí con su llave, que no se guarda ni sale. Solo si
    la autoridad pide en su índice firmado las raíces de esta región, el nodo pide además un testigo al servicio de
    identidad de Oracle (`auth.<región>.oraclecloud.com`) y firma con él la petición de esas raíces, que hará ella.
  · TPM: el certificado que grabó el fabricante y la respuesta al reto que la autoridad deja para este nodo (tpmek).

Las cuatro últimas, solo si la autoridad dice en su índice firmado que las admite. Lo que se obtiene se cifra para ella
(sealbox.seal_to) antes de salir: el relevo de Cloudflare no lo ve. La autoridad guarda el proveedor, el país y un
resumen del id de la instancia. En un servidor donde nadie firma nada, el nodo sigue siendo un nodo normal.
"""
from __future__ import annotations

import base64
import email.utils
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from arx import attest

METADATA = "http://169.254.169.254"
METADATA_ALIBABA = "http://100.100.100.200"
DMI = "/sys/class/dmi/id"
TIMEOUT_S = 1.5
TOKEN_TIMEOUT_S = 10
MAX_BODY = 32768


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


# sin proxies: una variable http_proxy del entorno no puede desviar la petición (ni recibir el token)
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _req(method: str, path: str, headers: dict, opener=None, timeout: float = TIMEOUT_S,
         want_header: tuple[str, str] | None = None, base: str = METADATA, data: bytes | None = None) -> bytes | None:
    """El cuerpo de un 200 del servidor de metadatos, o None. Nunca lanza."""
    req = urllib.request.Request(base + path, method=method, headers=headers,
                                 data=b"" if method == "PUT" else data)
    try:
        with (opener or _OPENER).open(req, timeout=timeout) as r:   # noqa: S310 - los metadatos o el servicio de Oracle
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


def _token(brand: str, base: str, opener) -> dict | None:
    """La cabecera con el testigo de sesión de los metadatos (AWS y Alibaba Cloud lo piden igual)."""
    token = _req("PUT", "/latest/api/token", {f"X-{brand}-metadata-token-ttl-seconds": "60"}, opener, base=base)
    if not token or len(token) > 512:
        return None
    try:
        return {f"X-{brand}-metadata-token": token.decode("ascii").strip()}
    except UnicodeDecodeError:
        return None


def aws(opener=None) -> dict | None:
    h = _token("aws-ec2", METADATA, opener)
    if h is None:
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


# ── 0.1.3 (B68): Azure, Alibaba Cloud, Oracle Cloud y TPM ────────────────────
def azure(net: str, node: str, at: int, opener=None) -> dict | None:
    from arx import attest_x509
    body = _req("GET", "/metadata/attested/document?api-version=2025-04-07&nonce="
                + attest_x509.azure_nonce(net, node, at), {"Metadata": "true"}, opener)
    try:
        doc = json.loads(body or b"")
        if doc.get("encoding") != "pkcs7":
            return None
        attest_x509.unb64(doc.get("signature"), 16000)
    except (ValueError, AttributeError):
        return None
    return {"p": "azure", "sig": doc["signature"]}


def alibaba(net: str, node: str, at: int, opener=None) -> dict | None:
    from arx import attest_x509
    h = _token("aliyun-ecs", METADATA_ALIBABA, opener)
    if h is None:
        return None
    path = "/latest/dynamic/instance-identity/"
    doc = _req("GET", path + "document", h, opener, base=METADATA_ALIBABA)
    sig = _req("GET", f"{path}pkcs7?audience={attest_x509.alibaba_audience(net, node, at)}", h, opener,
               base=METADATA_ALIBABA)
    try:
        if not isinstance(json.loads(doc or b""), dict) or len(doc) > 4096:
            return None
        text = (sig or b"").decode("ascii").strip()
        attest_x509.unb64(text, 12000)
        return {"p": "alibaba", "doc": doc.decode("utf-8"), "sig": text}
    except ValueError:
        return None


def _rsa_key(pem: str) -> tuple[int, int]:
    """(n, d) de una llave privada RSA en PEM (PKCS#1 o PKCS#8); lanza ValueError."""
    m = re.search(r"-----BEGIN (?:RSA )?PRIVATE KEY-----(.+?)-----END", pem, re.S)
    if not m:
        raise ValueError("key")
    der = base64.b64decode("".join(m.group(1).split()), validate=True)
    for _ in range(2):
        tag, start, end = attest._tlv(der, 0)
        kids = attest._children(der, start, end)
        if tag != 0x30 or len(kids) < 3:
            break
        if kids[2][0] == 0x04:                               # PKCS#8: la PKCS#1 va dentro
            der = der[kids[2][2]:kids[2][3]]
            continue
        if len(kids) >= 9 and all(k[0] == 2 for k in kids[:4]):
            return tuple(int.from_bytes(der[kids[i][2]:kids[i][3]], "big") for i in (1, 3))
        break
    raise ValueError("key")


def _rsa_sign(n: int, d: int, message: bytes) -> str:
    size = -(-n.bit_length() // 8)
    t = attest._DIGESTINFO["sha256"] + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t
    return base64.b64encode(pow(int.from_bytes(em, "big"), d, n).to_bytes(size, "big")).decode("ascii")


def _oci_auth(key: tuple[int, int], key_id: str, method: str, path: str, headers: dict) -> str:
    """La cabecera Authorization de una petición a Oracle (firmas HTTP): `headers`, en el orden en que se firman."""
    names = ["date", "(request-target)", *(h for h in headers if h != "date")]
    values = {**headers, "(request-target)": f"{method} {path}"}
    text = "\n".join(f"{h}: {values[h]}" for h in names)
    return f'Signature version="1",headers="{" ".join(names)}",keyId="{key_id}",algorithm="rsa-sha256",' \
           f'signature="{_rsa_sign(*key, text.encode())}"'


def _oracle_requests(who: dict, key: tuple[int, int], leaf: bytes, middle: bytes, at: int, opener) -> list[dict]:
    """Dos peticiones de las raíces de esta región, firmadas para dentro de unos minutos (la autoridad recoge los
    latidos cada diez): solo sirven para eso y solo cinco minutos cada una."""
    from arx import attest_x509, blindsig
    host = attest_x509.oracle_host(who["region"])
    fresh = blindsig.generate(2048)

    def num(v: int) -> bytes:
        return _der(2, v.to_bytes(v.bit_length() // 8 + 1, "big"))
    rsa = bytes.fromhex("300d06092a864886f70d0101010500")
    public = _der(0x30, rsa + _der(3, b"\0" + _der(0x30, num(fresh["n"]) + num(fresh["e"]))))
    body = json.dumps({"certificate": attest_x509.b64(leaf), "publicKey": attest_x509.b64(public),
                       "intermediateCertificates": [attest_x509.b64(middle)], "fingerprintAlgorithm": "SHA256"}).encode()
    headers = {"date": email.utils.formatdate(at, usegmt=True), "content-length": str(len(body)),
               "content-type": "application/json", "x-content-sha256": attest_x509.b64(hashlib.sha256(body).digest())}
    key_id = f"{who['tenant']}/fed-x509-sha256/{hashlib.sha256(leaf).digest().hex(':')}"
    auth = _oci_auth(key, key_id, "post", attest_x509.OCI_TOKEN_PATH, headers)
    got = _req("POST", attest_x509.OCI_TOKEN_PATH, {**headers, "authorization": auth}, opener, TOKEN_TIMEOUT_S,
               base=f"https://{host}", data=body)
    try:
        token = json.loads(got or b"")["token"]
    except (ValueError, KeyError, TypeError):
        return []
    out = []
    for later in (240, 540):
        date = email.utils.formatdate(at + later, usegmt=True)
        out.append({"d": date, "a": _oci_auth((fresh["n"], fresh["d"]), f"ST${token}", "get", attest_x509.OCI_ROOTS_PATH,
                                              {"date": date, "host": host})})
    return attest_x509.oracle_requests(out)


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def oracle(net: str, node: str, at: int, wanted=(), opener=None) -> dict | None:
    from arx import attest_x509, x509min
    parts = []
    for name in ("cert.pem", "intermediate.pem", "key.pem"):
        body = _req("GET", f"/opc/v2/identity/{name}", {"Authorization": "Bearer Oracle"}, opener)
        if not body:
            return None
        parts.append(body.decode("ascii", "replace"))
    try:
        leaf, middle = (attest.pem_der(p) for p in parts[:2])
        key, who = _rsa_key(parts[2]), attest_x509.oracle_subject(x509min.Cert(leaf))
        out = {"p": "oracle", "c": attest_x509.b64(leaf), "i": attest_x509.b64(middle),
               "s": _rsa_sign(*key, attest_x509.oracle_message(net, node, at))}
    except (ValueError, OverflowError):
        return None
    if who["region"] and who["tenant"] and who["region"] in wanted:
        asked = _oracle_requests(who, key, leaf, middle, at, opener)
        if asked:
            out["q"] = asked
    return out


def tpm(net: str, node: str, at: int, challenge: dict | None, memo: dict) -> dict | None:
    """El certificado del TPM y, si la autoridad ya dejó un reto para este nodo, su respuesta. `memo` guarda entre
    latidos lo leído del chip (un día) y el secreto del reto abierto: cada latido lo prueba con su hora."""
    from arx import attest_x509, tpmek
    if not 0 <= at - float(memo.get("at") or 0) < 86400 or not memo.get("ek"):
        got = tpmek.read()
        if got is None:
            memo.clear()
            return None
        ek = attest_x509.b64(got["cert"])
        if memo.get("ek") != ek or memo.get("n") != got["name"].hex():
            memo.clear()
        memo.update(at=at, ek=ek, kind=got["kind"], ch=[attest_x509.b64(c) for c in got["chain"]], n=got["name"].hex())
    if isinstance(challenge, dict) and challenge.get("id") != memo.get("id"):
        try:
            secret = tpmek.activate(memo["kind"], attest_x509.unb64(memo["ek"], 8000),
                                    attest_x509.unb64(challenge.get("b"), 512), attest_x509.unb64(challenge.get("s"), 1024))
        except ValueError:
            secret = None
        if secret and isinstance(challenge.get("id"), str):
            memo.update(id=challenge["id"], secret=secret.hex())
    out = {"p": "tpm", "ek": memo["ek"], "n": memo["n"], **({"ch": memo["ch"]} if memo.get("ch") else {})}
    if memo.get("secret"):
        out["c"] = {"id": memo["id"],
                    "mac": attest_x509.ek_answer(bytes.fromhex(memo["secret"]), net, node, at, memo["id"])}
    return out


def _brand() -> str | None:
    """De quién es la máquina según su firmware: "azure", "oracle", "alibaba", "" (de otro) o None (no se puede leer)."""
    said = {}
    for name in ("chassis_asset_tag", "sys_vendor"):
        try:
            with open(os.path.join(DMI, name), encoding="utf-8", errors="replace", newline="\n") as f:
                said[name] = f.read(200).strip()
        except OSError:
            continue
    if not said:
        return None
    tag, vendor = said.get("chassis_asset_tag", ""), said.get("sys_vendor", "")
    return "azure" if tag == "7783-7084-3265-9085-8269-3286-77" else "oracle" if tag == "OracleCloud.com" else \
        "alibaba" if vendor == "Alibaba Cloud" else ""


def fetch(net: str, node: str, hint: str | None = None, opener=None, *, at: int | None = None,
          want: dict | None = None) -> dict | None:
    """La prueba de esta máquina, o None si no la firma nadie. `hint`: el proveedor de la vez anterior. `want`: lo que
    dice el índice de la autoridad, {"kinds": las que admite además de Google y AWS, "oci": regiones de las que pide las
    raíces, "ek": el reto de este nodo, "memo": lo que `tpm` recuerda}; sin él, solo Google y AWS."""
    want = want or {}
    memo = want.get("memo") if isinstance(want.get("memo"), dict) else {}
    ways = {"gcp": lambda: gcp(net, node, opener), "aws": lambda: aws(opener)}
    if at is not None:
        more = {"azure": lambda: azure(net, node, at, opener), "alibaba": lambda: alibaba(net, node, at, opener),
                "oracle": lambda: oracle(net, node, at, want.get("oci") or (), opener),
                "tpm": lambda: tpm(net, node, at, want.get("ek"), memo)}
        brand = _brand()
        for name in sorted(more, key=lambda n: (n == "tpm", n != brand)):
            if name in (want.get("kinds") or ()) and (name in ("tpm", brand, hint) or brand is None):
                ways[name] = more[name]
        if brand in ways:
            ways = {brand: ways[brand], **ways}
    if hint in ways:
        ways = {hint: ways[hint], **ways}
    for way in ways.values():
        got = way()
        if got:
            return got
    return None
