"""Los proveedores de mentira de las pruebas de identidad: cada uno firma como el suyo, con raíces y llaves de prueba, y
contesta por HTTP lo que contestan sus metadatos."""
from __future__ import annotations

import base64
import contextlib
import json
import time
import types
import urllib.error
import urllib.parse

import _x509make as X

from arx import x509min

CN, ORG_UNIT = "2.5.4.3", "2.5.4.11"
AIA = "http://cacerts.digicert.com/test-issuing.crt"


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


class Http:
    """Un `opener` de urllib que contesta con `answer(método, url, cabeceras en minúscula, cuerpo)` → bytes o None."""

    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def open(self, req, timeout=None):  # noqa: ARG002
        headers = {k.lower(): v for k, v in req.header_items()}
        self.asked.append((req.get_method(), req.full_url, headers))
        body = self.answer(req.get_method(), req.full_url, headers, req.data)
        if body is None:
            raise urllib.error.URLError("not here")
        return contextlib.nullcontext(types.SimpleNamespace(status=200, headers={}, read=lambda n=-1: body))


class Ca:
    """Raíz y autoridad intermedia."""

    def __init__(self, at: int, aia: str | None = AIA):
        self.at, self.aia = at, aia
        self.root_key, self.mid_key = X.Key(), X.Key()
        root, self.mid_name = [(CN, "Test Root")], [(CN, "Test Issuing")]
        self.root = X.cert(root, self.root_key.public, root, self.root_key, at=at, ca=True)
        self.mid = X.cert(self.mid_name, self.mid_key.public, root, self.root_key, at=at, ca=True)
        self.roots = x509min.load([self.root])

    def leaf(self, subject, key: X.Key, **over) -> bytes:
        return X.cert(subject, key.public, self.mid_name, self.mid_key, **{"at": self.at, "aia": self.aia, **over})


class Azure:
    kind, asn, country = "azure", 8075, "NL"

    def __init__(self, at: int, vm: str = "11111111-2222", host: str = "westeurope.metadata.azure.com",
                 with_middle: bool = False):
        self.ca, self.key, self.at, self.vm, self.with_middle = Ca(at), X.Key(), at, vm, with_middle
        self.cert = self.ca.leaf([(CN, host)], self.key, dns=[host], eku=["1.3.6.1.5.5.7.3.1"])
        self.http = Http(self.answer)

    def document(self, nonce: str, **over) -> str:
        def when(t):
            return time.strftime("%m/%d/%y %H:%M:%S -0000", time.gmtime(t))
        doc = {"vmId": self.vm, "subscriptionId": "sub-1", "nonce": nonce,
               "timeStamp": {"createdOn": when(self.at), "expiresOn": when(self.at + 6 * 3600)}, **over}
        return b64(X.cms(json.dumps(doc).encode(), self.cert, self.key, [self.ca.mid] if self.with_middle else []))

    def answer(self, method, url, headers, body):  # noqa: ARG002
        if not url.startswith("http://169.254.169.254/metadata/attested/document") or headers.get("metadata") != "true":
            return None
        nonce = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["nonce"][0]
        return json.dumps({"encoding": "pkcs7", "signature": self.document(nonce)}).encode()


class Alibaba:
    kind, asn, country = "alibaba", 45102, "DE"

    def __init__(self, at: int, region: str = "eu-central-1"):
        self.key = X.Key("rsa")
        name = [(CN, "Test Alibaba")]
        self.cert = X.cert(name, self.key.public, name, self.key, at=at)
        self.roots = x509min.load([self.cert])
        self.doc = json.dumps({"owner-account-id": "7", "instance-id": "i-ali", "region-id": region}, indent=1)
        self.http = Http(self.answer)

    def answer(self, method, url, headers, body):  # noqa: ARG002
        path = url.removeprefix("http://100.100.100.200")
        if path == url:
            return None
        if method == "PUT":
            return b"token-1"
        if headers.get("X-aliyun-ecs-metadata-token".lower()) != "token-1":
            return None
        if path.endswith("/document"):
            return self.doc.encode()
        said = path.partition("?audience=")[2]
        signed = f'{self.doc[:-1].rstrip()},"audience":"{said}"}}'.encode()
        return b64(X.cms(signed, self.cert, self.key, attached=False, attrs=False, digest="sha1")).encode()


class Oracle:
    kind, asn, country, region = "oracle", 31898, "DE", "eu-frankfurt-1"

    def __init__(self, at: int):
        self.ca, self.key = Ca(at, None), X.Key("rsa")
        self.instance = "ocid1.instance.oc1.eu-frankfurt-1.testinstance"
        self.cert = self.ca.leaf([(CN, self.instance), (ORG_UNIT, "opc-certtype:instance"),
                                  (ORG_UNIT, f"opc-instance:{self.instance}"),
                                  (ORG_UNIT, "opc-tenant:ocid1.tenancy.oc1..testtenant")], self.key)
        self.token = "header.body.signature-of-the-token"
        self.http = Http(self.answer)

    def answer(self, method, url, headers, body):
        pems = {"cert.pem": lambda: X.pem(self.cert), "intermediate.pem": lambda: X.pem(self.ca.mid),
                "key.pem": lambda: X.pem(self.key.pkcs1(), "RSA PRIVATE KEY")}
        if url.startswith("http://169.254.169.254/opc/v2/identity/") and headers.get("authorization") == "Bearer Oracle":
            return pems[url.rsplit("/", 1)[1]]().encode()
        if (method, url) == ("POST", f"https://auth.{self.region}.oraclecloud.com/v1/x509"):
            self.session = json.loads(body)
            self.login = headers
            return json.dumps({"token": self.token}).encode()
        return None

    def root_list(self, *certs) -> bytes:
        return json.dumps({"certificates": [b64(c) for c in certs or (self.ca.root,)]}).encode()


class Tpm:
    kind, asn, country = "tpm", 64512, "ES"

    def __init__(self, at: int):
        self.ca, self.key, self.name = Ca(at, "https://pki.infineon.com/test.crt"), X.Key("rsa"), "000b" + "5a" * 32
        self.cert = self.ca.leaf([(CN, "TPM")], self.key, eku=["2.23.133.8.1"])
        self.opened = 0

    def read(self):
        return {"kind": "rsa", "cert": self.cert, "chain": [self.ca.mid], "name": bytes.fromhex(self.name)}

    def activate(self, kind, cert, blob, hidden):  # noqa: ARG002
        import test_013_tpmek as t
        self.opened += 1
        return t.open_credential(self.key, bytes.fromhex(self.name), blob, hidden)
