"""Arx · attest: el «nodo verificado» de la red de Arx (rc12), solo con la biblioteca estándar.

Lo que un nodo declara de sí mismo no prueba nada: quien monta una red ficticia es root en sus máquinas y Arx es código
abierto. Lo que sí prueba algo es una firma de un tercero que el nodo no puede falsificar. La dan:

  · Google Cloud: el servidor de metadatos entrega un token JWT (RS256) firmado por Google con el destinatario que se
    le pida y una vida de una hora. Arx pide como destinatario «arx-network:<red>:<llave del nodo>»: el token solo
    vale para ese nodo y caduca. Con format=full lleva la zona y el id de la instancia.
  · AWS: el documento de identidad de la instancia (región, id de instancia, cuenta) con su firma RSA-SHA256, que se
    comprueba con el certificado público de AWS de su región. No lleva destinatario ni fecha: lo protege la unicidad
    (una instancia, un nodo) y la coherencia con la red desde la que llega.
  · Azure, Oracle Cloud, Alibaba Cloud y, en un servidor propio, la llave de fábrica de su TPM: en attest_x509.

Este módulo solo juzga (lo usa la autoridad del NAS, que es quien recibe la prueba cifrada para ella): firma, quién la
pide, frescura, y coherencia con lo que ve Cloudflare (el ASN del proveedor y el país de la región). El resultado:

  · verified    firma buena y coherente: el nodo es una instancia real de ese proveedor en ese país (o un TPM real).
  · unverified  sin prueba, o con una prueba buena que no cuadra con la red (una VPN, la geolocalización de una IP de
                nube que falla): no se excluye a nadie por eso; la verificación no da más peso en el sorteo.
  · invalid     firma falsa o manipulada, o un token para otro nodo: eso es mentir, y el nodo no es elegible.

De la prueba solo se guardan hechos derivados (proveedor, país, un resumen del id de la instancia): nunca la cuenta,
el proyecto ni el nombre de la máquina.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

# ── RSA PKCS#1 v1.5 (RFC 8017, 8.2.2) ────────────────────────────────────────
_DIGESTINFO = {"sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
               "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
               "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
               "sha1": bytes.fromhex("3021300906052b0e03021a05000414")}


def rsa_verify_sha256(n: int, e: int, message: bytes, signature: bytes) -> bool:
    """¿Es `signature` la firma RSASSA-PKCS1-v1_5/SHA-256 de `message` con (n, e)? Nunca lanza."""
    return _rsa_verify(n, e, message, signature, "sha256")


def _rsa_verify(n: int, e: int, message: bytes, signature: bytes, digest: str) -> bool:
    try:
        k = (n.bit_length() + 7) // 8
        if k < 128 or len(signature) != k or e < 3 or n <= 0:   # nada por debajo de 1024 bits
            return False
        s = int.from_bytes(signature, "big")
        if s >= n:
            return False
        em = pow(s, e, n).to_bytes(k, "big")
        t = _DIGESTINFO[digest] + hashlib.new(digest, message).digest()
        expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        return hmac.compare_digest(em, expected)
    except (ValueError, TypeError, OverflowError):
        return False


# ── DER y X.509 (lo justo: la llave RSA y la autofirma) ─────────────────────
class DerError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """(etiqueta, inicio del valor, fin del valor) del TLV en `pos`."""
    if pos + 2 > len(data):
        raise DerError("short")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DerError("length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise DerError("overrun")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """[(etiqueta, inicio del TLV, inicio del valor, fin)] de los hijos de un SEQUENCE."""
    out, pos = [], start
    while pos < end:
        tag, vs, ve = _tlv(data, pos)
        out.append((tag, pos, vs, ve))
        pos = ve
    return out


def _rsa_from_spki(data: bytes, vs: int, ve: int) -> tuple[int, int]:
    kids = _children(data, vs, ve)
    if len(kids) != 2 or kids[1][0] != 0x03:
        raise DerError("spki")
    alg = data[kids[0][2]:kids[0][3]]
    if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in alg:        # rsaEncryption
        raise DerError("not rsa")
    bs = kids[1][2]
    if data[bs] != 0:
        raise DerError("bitstring")
    tag, rs, re_ = _tlv(data, bs + 1)
    nums = _children(data, rs, re_)
    if tag != 0x30 or len(nums) != 2 or any(t != 0x02 for t, *_ in nums):
        raise DerError("rsa key")
    return (int.from_bytes(data[nums[0][2]:nums[0][3]], "big"), int.from_bytes(data[nums[1][2]:nums[1][3]], "big"))


def pem_der(pem: str) -> bytes:
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise DerError("pem")
    return base64.b64decode("".join(m.group(1).split()), validate=True)


def cert_rsa_key(pem: str, self_signed: bool = True) -> tuple[int, int]:
    """La llave RSA (n, e) de un certificado X.509. Con `self_signed`, el certificado tiene que estar firmado por su
    propia llave con sha256WithRSA: un carácter mal copiado de la página de AWS se nota aquí, no en un nodo honrado."""
    der = pem_der(pem)
    tag, vs, ve = _tlv(der, 0)
    top = _children(der, vs, ve)
    if tag != 0x30 or len(top) != 3:
        raise DerError("certificate")
    _t, tbs_s, tbs_vs, tbs_ve = top[0]
    tbs = _children(der, tbs_vs, tbs_ve)
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0                       # [0] version
    spki = tbs[i + 5]                                                # serial, alg, issuer, validity, subject, spki
    n, e = _rsa_from_spki(der, spki[2], spki[3])
    if self_signed:
        # sha256WithRSA; o sha1WithRSA (el de me-central-1): aquí solo prueba que el certificado está entero. La firma
        # de los documentos que se comprueba con esta llave es siempre SHA-256
        alg = der[top[1][2]:top[1][3]]
        digest = "sha256" if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b" in alg else \
            "sha1" if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05" in alg else None
        if digest is None:
            raise DerError("signature algorithm")
        sig = der[top[2][2]:top[2][3]]
        if top[2][0] != 0x03 or not sig or sig[0] != 0:
            raise DerError("signature")
        if not _rsa_verify(n, e, der[tbs_s:tbs_ve], sig[1:], digest):
            raise DerError("self-signature")
    return n, e


# ── Google: el token de identidad de la VM (JWT RS256) ───────────────────────
GOOGLE_ISS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
TOKEN_MAX_BYTES = 4096
CLOCK_SKEW_S = 300


def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def attest_aad(net: str, node: str, at: int) -> bytes:
    """El contexto del sobre cifrado para la autoridad: esa red, ese nodo, ese latido (pegado en otro, no abre)."""
    return f"arx-attest-v1|{net}|{node}|{int(at)}".encode()


def audience(net: str, node: str) -> str:
    """El destinatario que el nodo pide para su token: solo vale para esa red y esa llave."""
    return f"arx-network:{net}:{node}"


def jwt_claims(token: str, jwks: dict) -> tuple[str, dict | None]:
    """("ok", claims) si la firma RS256 es de una llave de `jwks`; ("unknown_key", None) si su kid no está (Google
    rota sus llaves: no se puede juzgar, no prueba nada); ("bad", None) si es basura o la firma no cuadra. Nunca
    lanza."""
    try:
        if not isinstance(token, str) or len(token) > TOKEN_MAX_BYTES or token.count(".") != 2:
            return "bad", None
        h64, p64, s64 = token.split(".")
        header = json.loads(_b64u(h64))
        if not isinstance(header, dict) or header.get("alg") != "RS256":
            return "bad", None
        key = next((k for k in (jwks or {}).get("keys") or [] if isinstance(k, dict) and k.get("kid") == header.get("kid")
                    and k.get("kty") == "RSA"), None)
        if key is None:
            return "unknown_key", None
        n = int.from_bytes(_b64u(key["n"]), "big")
        e = int.from_bytes(_b64u(key["e"]), "big")
        if not rsa_verify_sha256(n, e, f"{h64}.{p64}".encode("ascii"), _b64u(s64)):
            return "bad", None
        claims = json.loads(_b64u(p64))
        return ("ok", claims) if isinstance(claims, dict) else ("bad", None)
    except (ValueError, KeyError, TypeError, UnicodeError):
        return "bad", None


# ── regiones → país (ISO 3166-1, como el `country` de Cloudflare) ────────────
GCP_REGIONS = {
    "africa-south1": "ZA", "asia-east1": "TW", "asia-east2": "HK", "asia-northeast1": "JP", "asia-northeast2": "JP",
    "asia-northeast3": "KR", "asia-south1": "IN", "asia-south2": "IN", "asia-southeast1": "SG",
    "asia-southeast2": "ID", "australia-southeast1": "AU", "australia-southeast2": "AU", "europe-central2": "PL",
    "europe-north1": "FI", "europe-north2": "SE", "europe-southwest1": "ES", "europe-west1": "BE",
    "europe-west2": "GB", "europe-west3": "DE", "europe-west4": "NL", "europe-west6": "CH", "europe-west8": "IT",
    "europe-west9": "FR", "europe-west10": "DE", "europe-west12": "IT", "me-central1": "QA", "me-central2": "SA",
    "me-west1": "IL", "northamerica-northeast1": "CA", "northamerica-northeast2": "CA",
    "northamerica-south1": "MX", "southamerica-east1": "BR", "southamerica-west1": "CL", "us-central1": "US",
    "us-east1": "US", "us-east4": "US", "us-east5": "US", "us-south1": "US", "us-west1": "US", "us-west2": "US",
    "us-west3": "US", "us-west4": "US",
}
AWS_REGIONS = {
    "af-south-1": "ZA", "ap-east-1": "HK", "ap-east-2": "TW", "ap-northeast-1": "JP", "ap-northeast-2": "KR",
    "ap-northeast-3": "JP", "ap-south-1": "IN", "ap-south-2": "IN", "ap-southeast-1": "SG", "ap-southeast-2": "AU",
    "ap-southeast-3": "ID", "ap-southeast-4": "AU", "ap-southeast-5": "MY", "ap-southeast-6": "NZ",
    "ap-southeast-7": "TH", "ca-central-1": "CA", "ca-west-1": "CA", "eu-central-1": "DE", "eu-central-2": "CH",
    "eu-north-1": "SE", "eu-south-1": "IT", "eu-south-2": "ES", "eu-west-1": "IE", "eu-west-2": "GB",
    "eu-west-3": "FR", "il-central-1": "IL", "me-central-1": "AE", "me-south-1": "BH", "mx-central-1": "MX",
    "sa-east-1": "BR", "us-east-1": "US", "us-east-2": "US", "us-west-1": "US", "us-west-2": "US",
    "eusc-de-east-1": "DE", "cn-north-1": "CN", "cn-northwest-1": "CN", "us-gov-east-1": "US", "us-gov-west-1": "US",
}
# Los sistemas autónomos de cada proveedor desde los que sale una instancia (los principales)
PROVIDER_ASNS = {
    "gcp": {396982, 15169, 19527, 139070, 139190},
    "aws": {16509, 14618, 8987, 38895, 39111, 7224, 10124, 17493, 9059, 135630, 58588},
}
PROVIDERS = ("aws", "gcp", "azure", "oracle", "alibaba", "tpm")      # los cuatro últimos, en attest_x509


def _inst(provider: str, *parts: str) -> str:
    """Resumen del id de la instancia: la unicidad sin guardar el id, la cuenta ni el proyecto."""
    return hashlib.sha256("|".join(("arx-instance-v1", provider, *parts)).encode()).hexdigest()


def _result(state: str, provider: str | None = None, country: str | None = None, inst: str | None = None,
            why: str = "") -> dict:
    return {"state": state, "provider": provider, "country": country, "inst_h": inst, "why": why}


def assess(att, net: str, node: str, beat_at: int, asn, country, jwks: dict | None = None,
           aws_certs: dict | None = None, trust=None) -> dict:
    """El juicio de la prueba de un nodo, desde su último latido (`beat_at`, lo que firmó) y lo que Cloudflare vio de
    su conexión (`asn`, `country`). `att`: {"p": "gcp", "t": token} o {"p": "aws", "doc": texto, "sig": base64}.
    Las de Azure, Oracle, Alibaba y TPM las juzga attest_x509 con `trust` (su Trust)."""
    if att is None:
        return _result("unverified", why="none")
    if not isinstance(att, dict) or att.get("p") not in PROVIDERS:
        return _result("invalid", why="shape")
    if att["p"] not in ("gcp", "aws"):
        from arx import attest_x509
        return attest_x509.assess(att, net, node, beat_at, asn, country, trust)
    if att["p"] == "gcp":
        verdict, claims = jwt_claims(att.get("t"), jwks or {})
        if verdict == "unknown_key":
            return _result("unverified", "gcp", why="unknown key")
        if claims is None:
            return _result("invalid", "gcp", why="signature")
        if claims.get("iss") not in GOOGLE_ISS or claims.get("aud") != audience(net, node):
            return _result("invalid", "gcp", why="audience")
        iat, exp = claims.get("iat"), claims.get("exp")
        if type(iat) is not int or type(exp) is not int or not (iat - CLOCK_SKEW_S <= beat_at <= exp + CLOCK_SKEW_S):
            return _result("invalid", "gcp", why="stale")    # un token viejo pegado en un latido nuevo
        ce = ((claims.get("google") or {}).get("compute_engine") or {}) if isinstance(claims.get("google"), dict) \
            else {}
        zone, iid = ce.get("zone"), ce.get("instance_id")
        if not isinstance(zone, str) or not isinstance(iid, (str, int)):
            return _result("unverified", "gcp", why="no instance (format=full)")
        region = zone.rsplit("-", 1)[0]
        inst = _inst("gcp", str(ce.get("project_number") or ce.get("project_id") or ""), str(iid))
        where = GCP_REGIONS.get(region)
    else:
        doc, sig = att.get("doc"), att.get("sig")
        if not isinstance(doc, str) or not isinstance(sig, str) or len(doc) > 4096 or len(sig) > 1024:
            return _result("invalid", "aws", why="shape")
        try:
            fields = json.loads(doc)
            raw_sig = base64.b64decode("".join(sig.split()), validate=True)
        except (ValueError, UnicodeError):
            return _result("invalid", "aws", why="shape")
        region = fields.get("region") if isinstance(fields, dict) else None
        key = (aws_certs or {}).get(region) if isinstance(region, str) else None
        if key is None:
            return _result("unverified", "aws", why="region without certificate")
        if not rsa_verify_sha256(key[0], key[1], doc.encode("utf-8"), raw_sig):
            return _result("invalid", "aws", why="signature")
        iid, account = fields.get("instanceId"), fields.get("accountId")
        if not isinstance(iid, str) or not isinstance(account, str):
            return _result("invalid", "aws", why="shape")
        inst = _inst("aws", account, iid)
        where = AWS_REGIONS.get(region)
    provider = att["p"]
    if where is None:
        return _result("unverified", provider, inst=inst, why="unknown region")
    if asn not in PROVIDER_ASNS[provider]:
        return _result("unverified", provider, where, inst, why="network")     # no llega desde ese proveedor
    if country != where:
        return _result("unverified", provider, where, inst, why="country")
    return _result("verified", provider, where, inst)


def unique(results: dict[str, dict]) -> dict[str, dict]:
    """Una instancia, un nodo: si dos nodos presentan la misma, ninguno queda verificado (copiar la prueba de una
    máquina real a otras no multiplica nada)."""
    seen: dict[str, list[str]] = {}
    for node, r in results.items():
        if r.get("state") == "verified" and r.get("inst_h"):
            seen.setdefault(r["inst_h"], []).append(node)
    out = dict(results)
    for nodes in seen.values():
        if len(nodes) > 1:
            for node in nodes:
                out[node] = {**out[node], "state": "unverified", "why": "shared instance"}
    return out
