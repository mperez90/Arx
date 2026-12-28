"""Arx · attest_x509: el juicio de las identidades que van firmadas con certificados: Azure, Alibaba Cloud, Oracle Cloud y,
donde el proveedor no firma nada, la llave de fábrica de un TPM (0.1.3, B68). Solo lo usa la autoridad de la red; del
nodo sale lo que preparan `cloudid` y `tpmek`.

  · Azure: el documento atestado del IMDS (CMS con el contenido dentro). Lleva un `nonce` de diez cifras que sale de la
    red, el nodo y la hora del latido; lo firma `<región>.metadata.azure.com` con una cadena pública.
  · Alibaba Cloud: el documento de identidad firmado (CMS) con un `audience` que sale de lo mismo; la llave es la única
    que publica Alibaba, fijada en attest_roots.
  · Oracle Cloud: el certificado de la instancia y una firma con su llave (que no sale de la máquina) sobre este latido.
    Las raíces son de cada región y solo las da su servicio a una petición firmada por una instancia: la autoridad pide
    en su índice la de una región (`need`), un nodo de esa región manda la petición ya firmada y ella la presenta.
  · TPM: el certificado de la llave de respaldo (EK), que firmó el fabricante, y la respuesta a un reto que solo ese
    chip puede abrir (tpmek). Un chip, un nodo.

Qué se dice de cada cosa: «invalid» solo si la firma del proveedor es buena y lo firmado es de otro nodo, de otra hora
o de otra red (alguien presentó como suya la prueba de otra máquina). Lo que no se sabe leer, no encadena o no cuadra
por la firma queda «unverified»: no da nada a quien lo manda y un formato nuevo del proveedor no excluye a nadie.
"""
from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import json
import re
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from arx import attest, x509min
from arx.attest import CLOCK_SKEW_S, DerError, _inst, _result

PROVIDERS = ("azure", "oracle", "alibaba", "tpm")


@dataclass
class Trust:
    """Con qué juzga la autoridad: raíces fijadas, autoridades intermedias que ya encadenó, raíces de Oracle por región
    y los retos vivos del nodo que se juzga ([{id, ek, secret}])."""
    azure: list = field(default_factory=list)
    alibaba: list = field(default_factory=list)
    tpm: list = field(default_factory=list)
    pool: list = field(default_factory=list)
    oracle: dict = field(default_factory=dict)
    ek: list = field(default_factory=list)
    renew: dict = field(default_factory=dict)    # lo deja el juicio: con qué renovar las raíces de una región


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text, top: int) -> bytes:
    """Los bytes de un base64 de como mucho `top` caracteres; lanza ValueError."""
    if not isinstance(text, str) or not 0 < len(text) <= top:
        raise ValueError("base64")
    return base64.b64decode("".join(text.split()), validate=True)


PACK_MAX = 64 * 1024


def pack(att: dict) -> bytes:
    """La prueba como viaja dentro del sobre: comprimida (los certificados y dos peticiones con el mismo testigo no
    cabrían en un latido)."""
    return zlib.compress(json.dumps(att, separators=(",", ":")).encode(), 9)


def unpack(data: bytes):
    """Lo que había dentro del sobre: JSON tal cual (Google y AWS) o comprimido; lanza ValueError."""
    if data[:1] != b"{":
        d = zlib.decompressobj()
        try:
            data = d.decompress(data, PACK_MAX)
        except zlib.error as e:
            raise ValueError("compressed") from e
        if d.unconsumed_tail or not d.eof:
            raise ValueError("too large")
    return json.loads(data)


def _bound(name: str, net: str, node: str, at: int) -> bytes:
    return hashlib.sha256(f"arx-{name}-v1|".encode() + attest.attest_aad(net, node, at)).digest()


# ── Azure ────────────────────────────────────────────────────────────────────
AZURE_REGIONS = {
    **dict.fromkeys(("eastus", "eastus2", "southcentralus", "westus", "westus2", "westus3", "centralus", "northcentralus",
                     "westcentralus", "usgovvirginia", "usgovarizona", "usgovtexas", "usgoviowa", "usdodcentral",
                     "usdodeast", "usseceast", "ussecwest"), "US"),
    **dict.fromkeys(("australiaeast", "australiasoutheast", "australiacentral", "australiacentral2"), "AU"),
    **dict.fromkeys(("centralindia", "southindia", "westindia", "jioindiawest", "jioindiacentral"), "IN"),
    **dict.fromkeys(("chinaeast", "chinaeast2", "chinaeast3", "chinanorth", "chinanorth2", "chinanorth3"), "CN"),
    "southeastasia": "SG", "eastasia": "HK", "northeurope": "IE", "westeurope": "NL", "swedencentral": "SE",
    "swedensouth": "SE", "uksouth": "GB", "ukwest": "GB", "southafricanorth": "ZA", "southafricawest": "ZA",
    "japaneast": "JP", "japanwest": "JP", "koreacentral": "KR", "koreasouth": "KR", "newzealandnorth": "NZ",
    "canadacentral": "CA", "canadaeast": "CA", "austriaeast": "AT", "belgiumcentral": "BE", "francecentral": "FR",
    "francesouth": "FR", "germanywestcentral": "DE", "germanynorth": "DE", "italynorth": "IT", "norwayeast": "NO",
    "norwaywest": "NO", "polandcentral": "PL", "spaincentral": "ES", "switzerlandnorth": "CH", "switzerlandwest": "CH",
    "mexicocentral": "MX", "uaenorth": "AE", "uaecentral": "AE", "brazilsouth": "BR", "brazilsoutheast": "BR",
    "israelcentral": "IL", "qatarcentral": "QA", "chilecentral": "CL", "indonesiacentral": "ID", "malaysiawest": "MY",
    "denmarkeast": "DK", "taiwannorth": "TW",
}
_AZURE_NAME = re.compile(r"(?:([a-z0-9]+)\.)?metadata\.azure\.(?:com|us|cn)")
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"


def azure_nonce(net: str, node: str, at: int) -> str:
    """Diez cifras, lo que admite el IMDS: atan el documento a esta red, este nodo y este latido."""
    return f"{int.from_bytes(_bound('azure', net, node, at), 'big') % 10 ** 10:010d}"


def _azure_time(text) -> int:
    m = re.fullmatch(r"(\d\d/\d\d/\d\d \d\d:\d\d:\d\d) [+-]0000", text if isinstance(text, str) else "")
    if not m:
        raise ValueError("time")
    return calendar.timegm(time.strptime(m.group(1), "%m/%d/%y %H:%M:%S"))


def _chain(leaf: x509min.Cert, extra: list, trust: Trust, roots: list, provider: str, at: int) -> dict | None:
    """None si encadena; si no, el veredicto (con la dirección de la autoridad que falta, si es de fiar pedirla)."""
    verdict, cert = x509min.chain(leaf, [*x509min.load(extra), *trust.pool], roots, at)
    if verdict == "ok":
        return None
    if verdict == "bad":
        return _result("unverified", provider, why="certificate not valid")
    url = next((u for u in cert.issuer_urls if aia_ok(provider, u)), None)
    return {**_result("unverified", provider, why="issuer not known yet" if url else "unknown issuer"),
            **({"need": {"aia": url}} if url else {})}


def _azure(att: dict, net: str, node: str, at: int, country, trust: Trust):
    cms = x509min.SignedData(unb64(att.get("sig"), 16000))
    leaf = cms.signer()
    names = [m for m in map(_AZURE_NAME.fullmatch, leaf.dns or [leaf.common_name.lower()]) if m]
    if not names or (leaf.eku is not None and SERVER_AUTH not in leaf.eku):
        return _result("unverified", "azure", why="unknown issuer")
    bad = _chain(leaf, cms.certs, trust, trust.azure, "azure", at)
    if bad:
        return bad
    if cms.content is None or not cms.signed_by(leaf.key):
        return _result("unverified", "azure", why="signature")
    doc = json.loads(cms.content)
    stamp = doc.get("timeStamp")
    if doc.get("nonce") != azure_nonce(net, node, at):
        return _result("invalid", "azure", why="audience")
    if not _azure_time(stamp["createdOn"]) - CLOCK_SKEW_S <= at <= _azure_time(stamp["expiresOn"]) + CLOCK_SKEW_S:
        return _result("invalid", "azure", why="stale")
    vm = doc.get("vmId")
    if not isinstance(vm, str) or not vm:
        return _result("unverified", "azure", why="no instance")
    region = next((m.group(1) for m in names if m.group(1)), None)
    # sin región en el nombre: vale el país que se ve, si Azure tiene centros en él
    where = AZURE_REGIONS.get(region) if region else (country if country in AZURE_REGIONS.values() else None)
    return where, _inst("azure", str(doc.get("subscriptionId") or ""), vm)


# ── Alibaba Cloud ────────────────────────────────────────────────────────────
ALIBABA_REGIONS = {
    "cn-hongkong": "HK", "ap-southeast-1": "SG", "ap-southeast-2": "AU", "ap-southeast-3": "MY", "ap-southeast-5": "ID",
    "ap-southeast-6": "PH", "ap-southeast-7": "TH", "ap-northeast-1": "JP", "ap-northeast-2": "KR", "ap-south-1": "IN",
    "us-east-1": "US", "us-west-1": "US", "us-southeast-1": "US", "na-south-1": "MX", "eu-central-1": "DE",
    "eu-west-1": "GB", "me-east-1": "AE", "me-central-1": "SA",
}


def alibaba_region(region) -> str | None:
    if not isinstance(region, str):
        return None
    return ALIBABA_REGIONS.get(region) or ("CN" if re.fullmatch(r"cn-[a-z0-9-]{1,40}", region) else None)


def alibaba_audience(net: str, node: str, at: int) -> str:
    return _bound("alibaba", net, node, at).hex()[:32]


def _alibaba(att: dict, net: str, node: str, at: int, trust: Trust):
    cms = x509min.SignedData(unb64(att.get("sig"), 12000))
    text, said = att.get("doc"), alibaba_audience(net, node, at)
    if not isinstance(text, str) or len(text) > 4096:
        raise ValueError("document")
    content = cms.content
    if content is None:                                     # va aparte: el documento con su audiencia, como lo arma Alibaba
        body = text.strip()
        content = f'{body[:-1].rstrip()},"audience":"{said}"}}'.encode()
    # su servicio resume con SHA-1; es una sola llave, la suya, y el contenido lo elige ella salvo la audiencia
    if not any(cms.signed_by(c.key, content, sha1=True) for c in trust.alibaba):
        return _result("unverified", "alibaba", why="signature")
    doc = json.loads(content)
    if doc.get("audience") != said:
        return _result("invalid", "alibaba", why="audience")
    iid = doc.get("instance-id")
    if not isinstance(iid, str) or not iid:
        return _result("unverified", "alibaba", why="no instance")
    return (alibaba_region(doc.get("region-id") or doc.get("region")),
            _inst("alibaba", str(doc.get("owner-account-id") or ""), iid))


# ── Oracle Cloud ─────────────────────────────────────────────────────────────
_OCI = """oc1 oraclecloud.com yny ap-chuncheon-1 KR hyd ap-hyderabad-1 IN mel ap-melbourne-1 AU bom ap-mumbai-1 IN
kix ap-osaka-1 JP icn ap-seoul-1 KR syd ap-sydney-1 AU nrt ap-tokyo-1 JP yul ca-montreal-1 CA yyz ca-toronto-1 CA
ams eu-amsterdam-1 NL fra eu-frankfurt-1 DE zrh eu-zurich-1 CH jed me-jeddah-1 SA dxb me-dubai-1 AE gru sa-saopaulo-1 BR
cwl uk-cardiff-1 GB lhr uk-london-1 GB iad us-ashburn-1 US phx us-phoenix-1 US sjc us-sanjose-1 US vcp sa-vinhedo-1 BR
scl sa-santiago-1 CL mtz il-jerusalem-1 IL mrs eu-marseille-1 FR sin ap-singapore-1 SG auh me-abudhabi-1 AE
lin eu-milan-1 IT arn eu-stockholm-1 SE jnb af-johannesburg-1 ZA cdg eu-paris-1 FR qro mx-queretaro-1 MX
mad eu-madrid-1 ES ord us-chicago-1 US mty mx-monterrey-1 MX aga us-saltlake-2 US bog sa-bogota-1 CO
vap sa-valparaiso-1 CL xsp ap-singapore-2 SG ruh me-riyadh-1 SA onm ap-delhi-1 IN hsg ap-batam-1 ID orf eu-madrid-3 ES
nrq eu-turin-1 IT jbp ap-kulai-2 MY lej af-casablanca-1 MA kxt af-nairobi-1 KE
oc2 oraclegovcloud.com lfi us-langley-1 US luf us-luke-1 US
oc3 oraclegovcloud.com ric us-gov-ashburn-1 US pia us-gov-chicago-1 US tus us-gov-phoenix-1 US
oc4 oraclegovcloud.uk ltn uk-gov-london-1 GB brs uk-gov-cardiff-1 GB
oc8 oraclecloud8.com nja ap-chiyoda-1 JP ukb ap-ibaraki-1 JP
oc9 oraclecloud9.com mct me-dcc-muscat-1 OM ibr me-ibri-1 OM
oc10 oraclecloud10.com wga ap-dcc-canberra-1 AU
oc14 oraclecloud14.com bgy eu-dcc-milan-1 IT mxp eu-dcc-milan-2 IT snn eu-dcc-dublin-2 IE ork eu-dcc-dublin-1 IE
dtm eu-dcc-rating-2 DE dus eu-dcc-rating-1 DE
oc15 oraclecloud15.com dac ap-dcc-gazipur-1 BD
oc19 oraclecloud.eu vll eu-madrid-2 ES str eu-frankfurt-2 DE"""


def _oci_tables() -> tuple[dict, dict]:
    regions, short, realm, words = {}, {}, None, _OCI.split()
    while words:
        if words[0].startswith("oc") and words[0][2:].isdigit():
            realm, words = (words[0], words[1]), words[2:]
        else:
            code, name, country, words = *words[:3], words[3:]
            regions[name] = (country, *realm)
            short[code] = name
    return regions, short


OCI_REGIONS, OCI_SHORT = _oci_tables()                       # región → (país, dominio de seguridad, dominio DNS)
OCI_ROOTS_PATH = "/v1/instancePrincipalRootCACertificates"
OCI_TOKEN_PATH = "/v1/x509"
_OCID = re.compile(r"ocid1\.instance\.(oc\d{1,3})\.([a-z0-9-]{0,40})\.[a-z0-9.-]{1,200}")


def oracle_host(region: str) -> str | None:
    row = OCI_REGIONS.get(region)
    return f"auth.{region}.{row[2]}" if row else None


def oracle_message(net: str, node: str, at: int) -> bytes:
    return b"arx-oci-v1|" + attest.attest_aad(net, node, at)


def oracle_subject(cert: x509min.Cert) -> dict:
    """{"instance": ocid, "tenant": ocid, "region": identificador} del sujeto del certificado de una instancia."""
    ous = dict(v.split(":", 1) for v in cert.attributes("2.5.4.11") if ":" in v)
    m = _OCID.fullmatch(ous.get("opc-instance", ""))
    region = OCI_SHORT.get(m.group(2), m.group(2)) if m else None
    if region not in OCI_REGIONS or OCI_REGIONS[region][1] != m.group(1) or ous.get("opc-certtype") != "instance":
        region = None
    return {"instance": m.group(0) if m else None, "tenant": ous.get("opc-tenant") or ous.get("opc-identity"),
            "region": region}


_OCI_AUTH = re.compile(r'Signature version="1",headers="date \(request-target\) host",keyId="ST\$[A-Za-z0-9._~+/=-]{16,4096}",'
                       r'algorithm="rsa-sha256",signature="[A-Za-z0-9+/=]{16,1024}"')


def oracle_requests(items) -> list[dict]:
    """Las peticiones firmadas que trae un nodo, solo si son dos cabeceras bien formadas: [{"d": fecha, "a": firma}]."""
    out = []
    for q in items[:2] if isinstance(items, list) else []:
        if isinstance(q, dict) and isinstance(q.get("a"), str) and _OCI_AUTH.fullmatch(q["a"]) \
                and re.fullmatch(r"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT", str(q.get("d"))):
            out.append({"d": q["d"], "a": q["a"]})
    return out


def _oracle(att: dict, net: str, node: str, at: int, trust: Trust):
    leaf = x509min.Cert(unb64(att.get("c"), 8000))
    who = oracle_subject(leaf)
    if not who["region"]:
        return _result("unverified", "oracle", why="unknown region")
    need = {"need": {"oracle": who["region"], "get": oracle_requests(att.get("q"))}}
    roots = trust.oracle.get(who["region"]) or []
    if not roots:
        return {**_result("unverified", "oracle", why="roots of its region pending"), **need}
    bad = _chain(leaf, [unb64(att.get("i"), 8000)], trust, roots, "oracle", at)
    if bad:
        return {**bad, **need}                               # Oracle cambia sus raíces: se vuelven a pedir
    if leaf.key[0] != "rsa" or not x509min.verify(leaf.key, x509min.RSA_KEYS[0], oracle_message(net, node, at),
                                                  unb64(att.get("s"), 1024), "sha256"):
        return _result("invalid", "oracle", why="signature")   # el certificado es bueno y quien lo manda no tiene su llave
    if need["need"]["get"]:                                  # peticiones pedidas para renovar unas raíces que aún valen
        trust.renew = {"need": {**need["need"], "ok": True}}
    return OCI_REGIONS[who["region"]][0], _inst("oracle", str(who["tenant"] or ""), who["instance"])


# ── TPM ──────────────────────────────────────────────────────────────────────
EK_EKU = "2.23.133.8.1"                                     # tcg-kp-EKCertificate


def ek_answer(secret: bytes, net: str, node: str, at: int, challenge: str) -> str:
    return hmac.new(secret, attest.attest_aad(net, node, at) + b"|" + challenge.encode(), hashlib.sha256).hexdigest()


def ek_chain(leaf: x509min.Cert, extra: list, trust: Trust, at: int) -> dict | None:
    """None si es el certificado de la llave de respaldo de un TPM y llega a su fabricante; si no, el veredicto."""
    if leaf.eku is None or EK_EKU not in leaf.eku or leaf.ca is not None:
        return _result("unverified", "tpm", why="not a TPM endorsement key")
    return _chain(leaf, extra, trust, trust.tpm, "tpm", at)


def _tpm(att: dict, net: str, node: str, at: int, trust: Trust) -> dict:
    leaf = x509min.Cert(unb64(att.get("ek"), 8000))
    name = att.get("n")
    extra = att.get("ch") if isinstance(att.get("ch"), list) else []
    if not isinstance(name, str) or not re.fullmatch(r"000b[0-9a-f]{64}", name):
        raise ValueError("name")
    bad = ek_chain(leaf, [unb64(c, 8000) for c in extra[:8]], trust, at)
    if bad:
        return bad
    # la llave, no el certificado: un fabricante puede certificar la misma dos veces y el chip sigue siendo uno
    ek = _inst("tpm", str(leaf.key[1] if leaf.key[0] == "rsa" else leaf.key[2]))
    said = att.get("c") if isinstance(att.get("c"), dict) else {}
    row = next((r for r in trust.ek if r["id"] == said.get("id") and r["ek"] == ek), None)
    need = {"need": {"ek": ek, "name": name, "key": leaf.key}}
    if row is None:
        return {**_result("unverified", "tpm", inst=ek, why="challenge pending"), **need}
    if not hmac.compare_digest(str(said.get("mac")).encode(),
                               ek_answer(row["secret"], net, node, at, row["id"]).encode()):
        return _result("unverified", "tpm", inst=ek, why="signature")
    return {**_result("verified", "tpm", inst=ek), **need, "answered": row["id"]}


# ── el juicio ────────────────────────────────────────────────────────────────
ASNS = {
    "azure": {8075, 8068, 8069, 8070, 8071, 8072, 8073, 8074, 12076, 3598, 6584, 58862, 58593},
    "alibaba": {45102, 37963, 134963, 24429, 45103, 45104, 59028, 59051},
    "oracle": {31898, 54253, 20054, 1219, 7160, 4192, 792, 793, 794, 52019, 39467, 43898, 393314},
}


def assess(att: dict, net: str, node: str, at: int, asn, country, trust: Trust | None) -> dict:
    """Como `attest.assess` (que llama aquí). El resultado puede llevar `need`: lo que la autoridad tiene que conseguir
    para juzgarla del todo la próxima vez. Nunca lanza."""
    provider, trust = att["p"], trust or Trust()
    try:
        if provider == "tpm":                                # un chip no tiene región ni sistema autónomo
            return _tpm(att, net, node, at, trust)
        got = _azure(att, net, node, at, country, trust) if provider == "azure" else \
            _alibaba(att, net, node, at, trust) if provider == "alibaba" else _oracle(att, net, node, at, trust)
    except (DerError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        return _result("unverified", provider, why="not understood")
    if isinstance(got, dict):
        return got
    where, inst = got
    return {**_place(provider, where, inst, asn, country), **trust.renew}


def _place(provider: str, where, inst: str, asn, country) -> dict:
    if where is None:
        return _result("unverified", provider, inst=inst, why="unknown region")
    if asn not in ASNS[provider]:
        return _result("unverified", provider, where, inst, why="network")
    if country != where:
        return _result("unverified", provider, where, inst, why="country")
    return _result("verified", provider, where, inst)


# ── autoridades intermedias: de dónde se pueden bajar ────────────────────────
AIA_HOSTS = {
    "azure": {"cacerts.digicert.com", "cacerts.digicert.cn", "caissuers.microsoft.com", "www.microsoft.com"},
    "tpm": {"pki.infineon.com", "sw-center.st.com", "secure.globalsign.com", "www.nuvoton.com", "trustedservices.intel.com",
            "tsci.intel.com", "ftpm.amd.com", "www.microsoft.com", "pki.nationstech.com", "pki.nsing.com.sg"},
}


def aia_ok(provider: str, url) -> bool:
    """Una dirección que la autoridad puede visitar: http(s) sin puerto ni usuario, en un servidor de ese emisor."""
    if not isinstance(url, str) or len(url) > 300 or not re.fullmatch(r"https?://[A-Za-z0-9./_%()+~-]+", url):
        return False
    parts = urlsplit(url)
    return parts.netloc.lower() in AIA_HOSTS.get(provider, ()) and ".." not in parts.path


def intermediate(first: bytes, provider: str, roots: list, pool: list, get, at: int) -> list[bytes]:
    """El certificado que se bajó y los que hagan falta por encima, solo si acaban en una raíz fijada; si no, []."""
    got, raw = [], first
    for _ in range(3):
        if b"-----BEGIN CERTIFICATE" in raw[:400]:
            raw = attest.pem_der(raw.decode("ascii", "replace"))
        cert = x509min.Cert(raw)
        if cert.ca is None:
            return []
        got.append(cert)
        verdict, last = x509min.chain(got[0], [*got[1:], *pool], roots, at)
        if verdict == "ok":
            return [c.der for c in got]
        url = next((u for u in last.issuer_urls if aia_ok(provider, u)), None) if verdict == "issuer" else None
        if url is None:
            return []
        raw = get(url)
    return []
