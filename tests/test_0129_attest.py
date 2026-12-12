"""rc12 · nodo verificado: la firma de un tercero (Google, AWS) que el nodo no puede falsificar.

Vectores en tests/vectors/attest.json, firmados con openssl (llaves de prueba, no de Google ni de AWS): un certificado
autofirmado sha256WithRSA como los de AWS, un documento de identidad con su firma base64 (RSA-SHA256) y tokens RS256
con su JWKS."""
import base64
import json
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import attest  # noqa: E402

V = json.load(open(os.path.join(os.path.dirname(__file__), "vectors", "attest.json")))
NODE, NET, BEAT = V["node"], V["net"], V["beat_at"]
AWS_KEY = attest.cert_rsa_key(V["aws"]["cert_pem"])
CERTS = {"eu-central-1": AWS_KEY}
JWKS = V["gcp"]["jwks"]


def gcp(name):
    return {"p": "gcp", "t": V["gcp"][name]}


def aws(doc=None, sig=None):
    return {"p": "aws", "doc": V["aws"]["doc"] if doc is None else doc, "sig": V["aws"]["sig_b64"] if sig is None else sig}


def judge(att, asn, country, beat=BEAT):
    return attest.assess(att, NET, NODE, beat, asn, country, jwks=JWKS, aws_certs=CERTS)


class Rsa(unittest.TestCase):
    def test_a_certificate_must_be_signed_by_itself(self):
        pem = V["aws"]["cert_pem"]
        n, e = attest.cert_rsa_key(pem)
        self.assertEqual(e, 65537)
        self.assertEqual(n.bit_length(), 2048)
        der = bytearray(attest.pem_der(pem))
        der[200] ^= 0x01                                              # un carácter mal copiado de la página
        bad = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(bytes(der)).decode() + "\n-----END CERTIFICATE-----"
        with self.assertRaises(attest.DerError):
            attest.cert_rsa_key(bad)

    def test_short_or_garbage_signatures_never_pass(self):
        n, e = AWS_KEY
        self.assertFalse(attest.rsa_verify_sha256(n, e, b"x", b""))
        self.assertFalse(attest.rsa_verify_sha256(n, e, b"x", b"\x00" * 256))
        self.assertFalse(attest.rsa_verify_sha256(n, e, b"x", b"\xff" * 256))
        self.assertFalse(attest.rsa_verify_sha256(3233, 17, b"x", b"\x01"))    # llave de juguete: nunca


class Google(unittest.TestCase):
    def test_a_real_vm_in_its_country_and_network_is_verified(self):
        r = judge(gcp("ok"), 396982, "DE")
        self.assertEqual((r["state"], r["provider"], r["country"]), ("verified", "gcp", "DE"))
        self.assertRegex(r["inst_h"], "^[0-9a-f]{64}$")
        self.assertNotIn("acme", json.dumps(r))                       # ni el proyecto ni el nombre de la máquina

    def test_a_token_for_another_node_is_a_lie(self):
        self.assertEqual(judge(gcp("other_aud"), 396982, "DE")["state"], "invalid")

    def test_an_old_token_in_a_new_beat_is_a_lie(self):
        self.assertEqual(judge(gcp("expired"), 396982, "DE")["state"], "invalid")

    def test_a_key_the_authority_does_not_have_yet_is_not_judged(self):
        """Google rota sus llaves: si la autoridad aún no tiene la del token, no puede juzgarlo (ni mentira ni prueba)."""
        self.assertEqual(judge(gcp("unknown_kid"), 396982, "DE")["state"], "unverified")
        self.assertEqual(attest.assess(gcp("ok"), NET, NODE, BEAT, 396982, "DE", jwks=None)["state"], "unverified")

    def test_wrong_issuer_or_tampered_payload_is_a_lie(self):
        self.assertEqual(judge(gcp("bad_iss"), 396982, "DE")["state"], "invalid")
        h, p, s = V["gcp"]["ok"].split(".")
        claims = json.loads(attest._b64u(p))
        claims["google"]["compute_engine"]["zone"] = "us-central1-a"
        p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        self.assertEqual(judge({"p": "gcp", "t": f"{h}.{p2}.{s}"}, 396982, "US")["state"], "invalid")

    def test_a_good_token_that_does_not_match_the_network_is_only_unverified(self):
        """Una VPN, o la geolocalización de una IP de nube que falla: no se excluye a nadie (no da peso)."""
        self.assertEqual(judge(gcp("ok"), 24940, "DE")["state"], "unverified")      # no llega desde Google
        self.assertEqual(judge(gcp("us_zone"), 396982, "DE")["state"], "unverified")  # región de EE. UU., país DE


class Amazon(unittest.TestCase):
    def test_a_signed_identity_document_is_verified(self):
        r = judge(aws(), 16509, "DE")
        self.assertEqual((r["state"], r["provider"], r["country"]), ("verified", "aws", "DE"))
        self.assertNotIn("123456789012", json.dumps(r))                # ni la cuenta

    def test_a_changed_document_is_a_lie(self):
        doc = V["aws"]["doc"].replace("eu-central-1a", "eu-central-1b")
        self.assertEqual(judge(aws(doc=doc), 16509, "DE")["state"], "invalid")

    def test_a_region_without_a_known_certificate_is_only_unverified(self):
        doc = V["aws"]["doc"].replace('"region" : "eu-central-1"', '"region" : "eu-west-1"')
        self.assertEqual(judge(aws(doc=doc), 16509, "IE")["state"], "unverified")

    def test_wrong_network_is_only_unverified(self):
        self.assertEqual(judge(aws(), 24940, "DE")["state"], "unverified")


class Rules(unittest.TestCase):
    def test_no_proof_is_simply_unverified(self):
        self.assertEqual(judge(None, 24940, "DE")["state"], "unverified")

    def test_garbage_is_a_lie(self):
        for att in ({"p": "azure"}, "x", {"p": "aws", "doc": 5}, {"p": "gcp", "t": "a.b"}):
            self.assertEqual(judge(att, 16509, "DE")["state"], "invalid", att)

    def test_one_instance_one_node(self):
        a = judge(gcp("ok"), 396982, "DE")
        got = attest.unique({"n1": a, "n2": dict(a), "n3": judge(aws(), 16509, "DE")})
        self.assertEqual(got["n1"]["state"], "unverified")
        self.assertEqual(got["n2"]["state"], "unverified")
        self.assertEqual(got["n3"]["state"], "verified")

    def test_every_region_maps_to_a_country_code(self):
        for table in (attest.GCP_REGIONS, attest.AWS_REGIONS):
            for region, cc in table.items():
                self.assertRegex(cc, "^[A-Z]{2}$", region)

class SealedToTheAuthority(unittest.TestCase):
    """La prueba de instancia viaja cifrada para la autoridad: Cloudflare (el relevo) solo ve texto cifrado."""
    def test_only_the_authority_opens_it_and_only_in_its_context(self):
        from arx import sealbox
        sec, pub = sealbox.x25519_keypair()
        blob = sealbox.seal_to(pub, b'{"p":"gcp"}', b"ctx-1")
        self.assertEqual(sealbox.open_from(sec, blob, b"ctx-1"), b'{"p":"gcp"}')
        with self.assertRaises(ValueError):
            sealbox.open_from(sec, blob, b"ctx-2")                    # pegado en otro latido
        other, _ = sealbox.x25519_keypair()
        with self.assertRaises(ValueError):
            sealbox.open_from(other, blob, b"ctx-1")
        bad = bytearray(blob)
        bad[-1] ^= 1
        with self.assertRaises(ValueError):
            sealbox.open_from(sec, bytes(bad), b"ctx-1")
        with self.assertRaises(ValueError):
            sealbox.open_from(sec, bytes(32) + blob[32:], b"ctx-1")    # punto de orden pequeño

class _Resp:
    def __init__(self, body, headers=None, status=200):
        self.body, self.headers, self.status = body, headers or {}, status

    def read(self, n=-1):
        return self.body[:n] if n >= 0 else self.body

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


class _Metadata:
    """Un servidor de metadatos falso: {(método, ruta sin consulta): (cuerpo, cabeceras)}."""
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def open(self, req, timeout=None):
        from urllib.error import URLError
        path = req.full_url.split("169.254.169.254", 1)[1]
        self.calls.append((req.get_method(), path, dict(req.header_items())))
        hit = self.routes.get((req.get_method(), path.split("?", 1)[0]))
        if hit is None:
            raise URLError("404")
        return _Resp(*hit)


class CloudId(unittest.TestCase):
    def test_google_token_for_this_node_only(self):
        from arx.modules import cloudid
        md = _Metadata({("GET", "/computeMetadata/v1/instance/service-accounts/default/identity"):
                        (V["gcp"]["ok"].encode(), {"Metadata-Flavor": "Google"})})
        got = cloudid.fetch(NET, NODE, opener=md)
        self.assertEqual(got, {"p": "gcp", "t": V["gcp"]["ok"]})
        method, path, headers = md.calls[0]
        self.assertIn("audience=arx-network%3Alab%3A" + NODE, path)
        self.assertIn("format=full", path)
        self.assertEqual(headers.get("Metadata-flavor"), "Google")

    def test_a_server_that_is_not_google_metadata_is_ignored(self):
        from arx.modules import cloudid
        md = _Metadata({("GET", "/computeMetadata/v1/instance/service-accounts/default/identity"):
                        (V["gcp"]["ok"].encode(), {})})                     # sin «Metadata-Flavor: Google»
        self.assertIsNone(cloudid.fetch(NET, NODE, opener=md))

    def test_aws_imdsv2_document_and_signature(self):
        from arx.modules import cloudid
        md = _Metadata({("PUT", "/latest/api/token"): (b"tok-123", {}),
                        ("GET", "/latest/dynamic/instance-identity/document"): (V["aws"]["doc"].encode(), {}),
                        ("GET", "/latest/dynamic/instance-identity/signature"): (V["aws"]["sig_b64"].encode(), {})})
        got = cloudid.fetch(NET, NODE, hint="aws", opener=md)
        self.assertEqual(got["p"], "aws")
        self.assertEqual(judge(got, 16509, "DE")["state"], "verified")
        self.assertEqual(md.calls[0][0], "PUT")                                 # IMDSv2: primero el token
        self.assertTrue(all(c[2].get("X-aws-ec2-metadata-token") == "tok-123" for c in md.calls[1:]))

    def test_elsewhere_there_is_nothing_and_no_proxy_is_used(self):
        from arx.modules import cloudid
        self.assertIsNone(cloudid.fetch(NET, NODE, opener=_Metadata({})))
        import urllib.request
        with mock.patch.dict(os.environ, {"http_proxy": "http://203.0.113.7:3128"}):
            opener = __import__("importlib").reload(cloudid)._OPENER
        self.assertFalse(any(getattr(h, "proxies", None) for h in opener.handlers))   # ni la del entorno


if __name__ == "__main__":
    unittest.main()
