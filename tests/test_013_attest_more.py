"""0.1.3 (B68): la identidad del servidor en Azure, Alibaba Cloud, Oracle Cloud y con la llave de fábrica de un TPM: lo
que pide el nodo, cómo viaja, cómo la juzga la autoridad y qué busca ella cuando le falta un certificado."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = Path(__file__).resolve().parent
for p in (HERE.parent / "tools" / "network", HERE.parent / "src", HERE):
    sys.path.insert(0, str(p))
import _clouds as C  # noqa: E402
import _x509make as X  # noqa: E402
import test_0123_authority as A  # noqa: E402

from arx import attest, attest_x509 as Q, consensus, jury, sealbox, tpmek, x509min  # noqa: E402
from arx.modules import cloudid, peers  # noqa: E402

# El documento atestado de ejemplo de la documentación de Azure (su llave es de 1.024 bits: se lee, no se acepta)
AZURE_SAMPLE = (
    "MIIEEgYJKoZIhvcNAQcCoIIEAzCCA/8CAQExDzANBgkqhkiG9w0BAQsFADCBugYJKoZIhvcNAQcBoIGsBIGpeyJub25jZSI6IjEyMzQ1NjY3NjYi"
    "LCJwbGFuIjp7Im5hbWUiOiIiLCJwcm9kdWN0IjoiIiwicHVibGlzaGVyIjoiIn0sInRpbWVTdGFtcCI6eyJjcmVhdGVkT24iOiIxMS8yMC8xOCAy"
    "MjowNzozOSAtMDAwMCIsImV4cGlyZXNPbiI6IjExLzIwLzE4IDIyOjA4OjI0IC0wMDAwIn0sInZtSWQiOiIifaCCAj8wggI7MIIBpKADAgECAhBn"
    "xW5Kh8dslEBA0E2mIBJ0MA0GCSqGSIb3DQEBBAUAMCsxKTAnBgNVBAMTIHRlc3RzdWJkb21haW4ubWV0YWRhdGEuYXp1cmUuY29tMB4XDTE4MTEy"
    "MDIxNTc1N1oXDTE4MTIyMDIxNTc1NlowKzEpMCcGA1UEAxMgdGVzdHN1YmRvbWFpbi5tZXRhZGF0YS5henVyZS5jb20wgZ8wDQYJKoZIhvcNAQEB"
    "BQADgY0AMIGJAoGBAML/tBo86ENWPzmXZ0kPkX5dY5QZ150mA8lommszE71x2sCLonzv4/UWk4H+jMMWRRwIea2CuQ5RhdWAHvKq6if4okKNt66f"
    "xm+YTVz9z0CTfCLmLT+nsdfOAsG1xZppEapC0Cd9vD6NCKyE8aYI1pliaeOnFjG0WvMY04uWz2MdAgMBAAGjYDBeMFwGA1UdAQRVMFOAENnYkHLa"
    "04Ut4Mpt7TkJFfyhLTArMSkwJwYDVQQDEyB0ZXN0c3ViZG9tYWluLm1ldGFkYXRhLmF6dXJlLmNvbYIQZ8VuSofHbJRAQNBNpiASdDANBgkqhkiG"
    "9w0BAQQFAAOBgQCLSM6aX5Bs1KHCJp4VQtxZPzXF71rVKCocHy3N9PTJQ9Fpnd+bYw2vSpQHg/AiG82WuDFpPReJvr7Pa938mZqW9HUOGjQKK2FY"
    "DTg6fXD8pkPdyghlX5boGWAMMrf7bFkup+lsT+n2tRw2wbNknO1tQ0wICtqy2VqzWwLi45RBwTGB6DCB5QIBATA/MCsxKTAnBgNVBAMTIHRlc3Rz"
    "dWJkb21haW4ubWV0YWRhdGEuYXp1cmUuY29tAhBnxW5Kh8dslEBA0E2mIBJ0MA0GCSqGSIb3DQEBCwUAMA0GCSqGSIb3DQEBAQUABIGAld1BM/yY"
    "Iqqv8SDE4kjQo3Ul/IKAVR8ETKcve5BAdGSNkTUooUGVniTXeuvDj5NkmazOaKZp9fEtByqqPOyw/nlXaZgOO44HDGiPUJ90xVYmfeK6p9RpJBu6"
    "kiKhnnYTelUk5u75phe5ZbMZfBhuPhXmYAdjc7Nmw97nx8NnprQ=")

NODE, OTHER, NOW = "a" * 64, "b" * 64, 1_796_400_000


def fetch(cloud, node=NODE, at=NOW, brand=None, **want):
    with mock.patch.object(cloudid, "_brand", return_value=brand or cloud.kind):
        return cloudid.fetch("prod", node, None, cloud.http, at=at, want={"kinds": Q.PROVIDERS, **want})


def judge(att, trust, node=NODE, at=NOW, asn=None, country=None, cloud=None):
    return attest.assess(att, "prod", node, at, asn or cloud.asn, country or cloud.country, trust=trust)


class Azure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = C.Azure(NOW)
        cls.att = fetch(cls.c)
        cls.known = Q.Trust(azure=cls.c.ca.roots, pool=x509min.load([cls.c.ca.mid]))

    def judge(self, att=None, trust=None, **kw):
        return judge(att or self.att, trust or self.known, cloud=self.c, **kw)

    def test_the_document_of_this_beat_is_verified(self):
        r = self.judge()
        self.assertEqual((r["state"], r["country"], r["provider"]), ("verified", "NL", "azure"))
        self.assertEqual(r["inst_h"], attest._inst("azure", "sub-1", self.c.vm))

    def test_another_node_or_hour_is_not_this_proof(self):
        self.assertEqual(self.judge(node=OTHER)["state"], "invalid")
        self.assertEqual(self.judge(at=NOW + 60)["state"], "invalid")
        late = {"p": "azure", "sig": self.c.document(Q.azure_nonce("prod", NODE, NOW + 9 * 3600))}
        self.assertEqual(self.judge(late, at=NOW + 9 * 3600)["why"], "stale")

    def test_a_missing_issuer_is_asked_for_and_then_it_chains(self):
        r = self.judge(trust=Q.Trust(azure=self.c.ca.roots))
        self.assertEqual((r["state"], r["need"]), ("unverified", {"aia": C.AIA}))
        got = Q.intermediate(X.pem(self.c.ca.mid).encode(), "azure", self.c.ca.roots, [], None, NOW)
        self.assertEqual(got, [self.c.ca.mid])
        self.assertEqual(Q.intermediate(C.Ca(NOW).mid, "azure", self.c.ca.roots, [], None, NOW), [])

    def test_network_and_country_must_match(self):
        self.assertEqual(self.judge(asn=64512)["why"], "network")
        self.assertEqual(self.judge(country="ES")["why"], "country")

    def test_only_the_name_of_the_service_signs(self):
        c = C.Azure(NOW, host="metadata.example.com")
        r = judge(fetch(c), Q.Trust(azure=c.ca.roots, pool=x509min.load([c.ca.mid])), cloud=c)
        self.assertEqual((r["state"], r["why"]), ("unverified", "unknown issuer"))

    def test_what_is_not_a_document_is_not_understood(self):
        for sig in ("", "!!", C.b64(b"\x30\x03\x02\x01\x00"), 7, None, self.att["sig"][:-40]):
            self.assertEqual(self.judge({"p": "azure", "sig": sig})["state"], "unverified")

    def test_the_sample_of_the_documentation_is_read(self):
        cms = x509min.SignedData(base64.b64decode(AZURE_SAMPLE))
        leaf = cms.signer()
        self.assertEqual(leaf.common_name, "testsubdomain.metadata.azure.com")
        self.assertEqual(json.loads(cms.content)["nonce"], "1234566766")
        _sid, digest, _attrs, _signed, _alg, sig = cms.signers[0]
        block = pow(int.from_bytes(sig, "big"), leaf.key[2], leaf.key[1]).to_bytes(128, "big")
        self.assertEqual((digest, block[-32:]), ("sha256", hashlib.sha256(cms.content).digest()))
        self.assertFalse(cms.signed_by(leaf.key))

    def test_addresses_the_authority_may_visit(self):
        for url in ("http://cacerts.digicert.com/a.crt", "https://www.microsoft.com/pkiops/certs/x%20y.crt"):
            self.assertTrue(Q.aia_ok("azure", url))
        for url in ("http://169.254.169.254/x", "http://cacerts.digicert.com:81/a", "http://a@cacerts.digicert.com/a",
                    "ftp://cacerts.digicert.com/a", "http://cacerts.digicert.com/../a", None):
            self.assertFalse(Q.aia_ok("azure", url))


class Alibaba(unittest.TestCase):
    def test_the_signed_document_of_this_beat(self):
        c = C.Alibaba(NOW)
        att, trust = fetch(c), Q.Trust(alibaba=c.roots)
        r = judge(att, trust, cloud=c)
        self.assertEqual((r["state"], r["country"]), ("verified", "DE"))
        self.assertEqual(r["inst_h"], attest._inst("alibaba", "7", "i-ali"))
        # la audiencia va en lo firmado y no en el documento: con otro nodo la firma ya no es de esto
        self.assertEqual(judge(att, trust, node=OTHER, cloud=c)["state"], "unverified")
        self.assertEqual(judge(att, Q.Trust(), cloud=c)["why"], "signature")


class Oracle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = C.Oracle(NOW)
        cls.att = fetch(cls.c)
        cls.trust = Q.Trust(oracle={cls.c.region: cls.c.ca.roots})

    def test_the_certificate_and_a_signature_of_its_key(self):
        self.assertNotIn("q", self.att)
        r = judge(self.att, self.trust, cloud=self.c)
        self.assertEqual((r["state"], r["country"]), ("verified", "DE"))
        self.assertEqual(judge(self.att, self.trust, node=OTHER, cloud=self.c)["state"], "invalid")

    def test_the_private_key_never_leaves(self):
        self.assertNotIn("PRIVATE", json.dumps(self.att))
        self.assertEqual(set(self.att), {"p", "c", "i", "s"})

    def test_the_roots_of_a_region_are_asked_with_a_request_signed_there(self):
        self.assertEqual(judge(self.att, Q.Trust(), cloud=self.c)["need"], {"oracle": self.c.region, "get": []})
        att = fetch(self.c, oci=[self.c.region])
        r = judge(att, Q.Trust(), cloud=self.c)
        self.assertEqual((r["why"], len(r["need"]["get"])), ("roots of its region pending", 2))
        # la entrada al servicio va firmada por el certificado de la instancia y las peticiones, por la llave de la sesión
        login = self.c.login
        text = "\n".join([f"date: {login['date']}", "(request-target): post /v1/x509",
                          *(f"{h}: {login[h]}" for h in ("content-length", "content-type", "x-content-sha256"))])
        sig = login["authorization"].rsplit('signature="', 1)[1][:-1]
        self.assertTrue(x509min.verify(self.c.key.public, x509min.RSA_KEYS[0], text.encode(), base64.b64decode(sig),
                                       "sha256"))
        session = x509min.spki(base64.b64decode(self.c.session["publicKey"]), 0)
        for q in r["need"]["get"]:
            text = f"date: {q['d']}\n(request-target): get {Q.OCI_ROOTS_PATH}\nhost: auth.{self.c.region}.oraclecloud.com"
            sig = q["a"].rsplit('signature="', 1)[1][:-1]
            self.assertTrue(x509min.verify(session, x509min.RSA_KEYS[0], text.encode(), base64.b64decode(sig), "sha256"))
            self.assertIn(self.c.token, q["a"])

    def test_requests_are_two_well_formed_headers_or_nothing(self):
        good = fetch(self.c, oci=[self.c.region])["q"]
        self.assertEqual(Q.oracle_requests(good * 3), good)
        for bad in ({"d": good[0]["d"], "a": good[0]["a"] + "\r\nX: 1"}, {"d": "now", "a": good[0]["a"]}, "x", {}):
            self.assertEqual(Q.oracle_requests([bad]), [])


class Certificates(unittest.TestCase):
    def test_any_changed_byte_is_read_or_refused(self):
        key = X.Key()
        der = X.cert([("2.5.4.3", "a")], key.public, [("2.5.4.3", "a")], key, at=NOW, dns=("a.example",))
        i = der.index(X.stamp(NOW - 86400)) + 2
        with self.assertRaises(x509min.DerError):
            x509min.Cert(der[:i] + b"20261332999999Z" + der[i + 15:])
        for i in range(len(der)):
            for v in (0, 0x7F, 0xFF, der[i] ^ 1):
                try:
                    x509min.Cert(der[:i] + bytes([v]) + der[i + 1:])
                except x509min.DerError:
                    pass


class TheTpm(unittest.TestCase):
    def test_a_challenge_only_that_chip_opens(self):
        c, memo = C.Tpm(NOW), {}
        trust = Q.Trust(tpm=c.ca.roots)
        with mock.patch.multiple(tpmek, read=c.read, activate=c.activate):
            r = judge(cloudid.tpm("prod", NODE, NOW, None, memo), trust, cloud=c)
            self.assertEqual((r["state"], r["why"]), ("unverified", "challenge pending"))
            need, secret = r["need"], os.urandom(32)
            blob, hidden = tpmek.make_credential(need["key"], bytes.fromhex(need["name"]), secret)
            trust.ek = [{"id": "01", "ek": need["ek"], "secret": secret}]
            reto = {"id": "01", "b": Q.b64(blob), "s": Q.b64(hidden)}
            att = cloudid.tpm("prod", NODE, NOW, reto, memo)
            cloudid.tpm("prod", NODE, NOW + 10800, reto, memo)
        self.assertEqual(c.opened, 1)                                     # el chip abre el reto una vez
        r = judge(att, trust, cloud=c)
        self.assertEqual((r["state"], r["answered"], r["country"]), ("verified", "01", None))
        self.assertEqual(judge(att, trust, node=OTHER, cloud=c)["state"], "unverified")
        self.assertEqual(judge(att, Q.Trust(), cloud=c)["state"], "unverified")


class TheNode(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from arx import config
        for p in (mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": f"{tmp.name}/c", "ARX_STATE_DIR": f"{tmp.name}/s"}),):
            p.start()
            self.addCleanup(p.stop)
        config._dirs.clear()
        self.addCleanup(config._dirs.clear)
        self.secret, self.public = sealbox.x25519_keypair()
        self.cfg = {"network": {"participate": True, "net": "prod", "worker_url": "https://w.example/network/v1"}}
        self.sent = []

    def beat(self, now=NOW):
        def post(url, body):  # noqa: ARG001
            self.sent.append(consensus.unseal(body, body["node"]))
            return 200, {"ok": True}
        peers.beat(self.cfg, post, now, ai=True)
        return self.sent[-1]

    def note(self, **doc):
        st = peers._load()
        peers._note_attest_key(st, {"attest_x25519": self.public.hex(), **doc}, peers.identity()["node"])
        peers._save(st)

    def test_only_what_the_authority_admits_is_asked(self):
        c = C.Azure(NOW)
        with mock.patch.object(cloudid, "_OPENER", c.http), mock.patch.object(cloudid, "_brand", return_value="azure"):
            self.note()
            self.assertNotIn("attest", self.beat())
            self.assertFalse([u for _m, u, _h in c.http.asked if "attested" in u])
            self.note(attest_more=["azure", "else"])                      # la autoridad ya las admite: se mira ya
            b = self.beat(NOW + 10800)
        raw = sealbox.open_from(self.secret, base64.b64decode(b["attest"]), attest.attest_aad("prod", b["node"], b["at"]))
        self.assertEqual(Q.unpack(raw)["p"], "azure")
        self.assertIn("Azure", peers.status_text(self.cfg))

    def test_the_challenge_of_this_node_and_no_other(self):
        c, me = C.Tpm(NOW), peers.identity()["node"]
        blob, hidden = tpmek.make_credential(c.key.public, bytes.fromhex(c.name), b"s" * 32)
        reto = {"id": "02", "b": Q.b64(blob), "s": Q.b64(hidden)}
        with mock.patch.multiple(tpmek, read=c.read, activate=c.activate), \
                mock.patch.object(cloudid, "_OPENER", C.Http(lambda *a: None)):
            self.note(attest_more=["tpm"], ek={OTHER: reto})
            self.beat()
            self.assertEqual(c.opened, 0)
            self.note(attest_more=["tpm"], ek={me: reto})
            b = self.beat(NOW + 10800)
        att = Q.unpack(sealbox.open_from(self.secret, base64.b64decode(b["attest"]),
                                         attest.attest_aad("prod", me, b["at"])))
        self.assertEqual(att["c"], {"id": "02", "mac": Q.ek_answer(b"s" * 32, "prod", me, b["at"], "02")})
        self.assertIn("TPM", peers.status_text(self.cfg))

    def test_the_longest_proof_fits_in_a_beat(self):
        c = C.Oracle(NOW)
        c.token = ".".join(base64.urlsafe_b64encode(os.urandom(700)).decode().rstrip("=") for _ in range(2))
        att = fetch(c, oci=[c.region])
        self.assertEqual(len(att["q"]), 2)
        text = peers._sealed_proof(self.public.hex(), att, b"x")
        self.assertLessEqual(len(text), peers.ATTEST_B64_MAX)
        self.assertEqual(Q.unpack(sealbox.open_from(self.secret, base64.b64decode(text), b"x")), att)
        big = {**att, "q": [{"d": "d", "a": C.b64(os.urandom(9000))}]}     # si no cabe, sin las peticiones
        text = peers._sealed_proof(self.public.hex(), big, b"x")
        self.assertNotIn("q", Q.unpack(sealbox.open_from(self.secret, base64.b64decode(text), b"x")))
        self.assertIsNone(peers._sealed_proof(self.public.hex(), {**att, "c": C.b64(os.urandom(9500))}, b"x"))

    def test_a_beat_leaves_for_the_next_one_what_does_not_fit(self):
        tip = {"n": 2**47, "head": "f" * 64, "key": "f" * 16}

        def sent(tickets, attest_):
            out = []
            with mock.patch.object(peers, "_attestation", return_value=attest_), \
                    mock.patch.object(peers.relaylog, "tip", return_value=tip), mock.patch.object(peers, "__version__", "9" * 40), \
                    mock.patch("arx.modules.beacon.obs_commit", return_value="f" * 64), \
                    mock.patch("arx.modules.canaryecho.ticket_requests", return_value=tickets):
                peers.beat({"network": {"net": "lab"}}, post=lambda url, body: out.append(body) or (200, {}), now=NOW)
            return len(json.dumps(out[0])), sorted({"tickets", "attest"} & json.loads(base64.b64decode(out[0]["payload"])).keys())
        ticket = ["f" * 512]
        proof = "A" * peers.ATTEST_B64_MAX
        self.assertEqual(sent(ticket, proof[:4000])[1], ["attest", "tickets"])
        size, parts = sent(ticket * 4, proof)
        self.assertEqual(parts, ["attest"])
        self.assertLessEqual(size, peers.MAX_ENVELOPE)
        size, parts = sent(ticket, "A" * 13_000)
        self.assertEqual(parts, [])
        self.assertLessEqual(size, peers.MAX_ENVELOPE)

    def test_the_size_of_a_beat_is_the_one_sent(self):
        ident, sent = peers.identity(), []
        for n in range(0, 7):
            obj = {"ctx": "arx-beat-v1", "x": "a" * n}
            peers._send(peers.settings({}), ident, "beat", obj, lambda url, body: sent.append(len(json.dumps(body))) or (200, {}))
            more = {**obj, "attest": "x" * 40}
            peers._send(peers.settings({}), ident, "beat", more, lambda url, body: sent.append(len(json.dumps(body))) or (200, {}))
            with mock.patch.object(peers, "MAX_ENVELOPE", sent[-1]):
                self.assertEqual(peers._fits(ident, more), more)
            with mock.patch.object(peers, "MAX_ENVELOPE", sent[-1] - 1):
                self.assertEqual(peers._fits(ident, more), obj)

    def test_what_is_unpacked_has_a_limit(self):
        import zlib
        self.assertEqual(Q.unpack(b'{"p":1}'), {"p": 1})
        for bad in (zlib.compress(b" " * (Q.PACK_MAX + 1)), zlib.compress(b"{}")[:-3], b"no", b""):
            with self.assertRaises(ValueError):
                Q.unpack(bad)


class TheAuthority(unittest.TestCase):
    def setUp(self):
        self.w = A.mature(self, 20)
        self.down, self.pages = [], {}

    def start(self, get_auth=None):
        drand = self.w.drand.get

        def get(url):
            if url in self.pages:
                self.down.append(url)
                return self.pages[url]
            return drand(url)
        self.w.authority = self.w.make(get=get, get_auth=get_auth)
        self.w.cycle()
        return self.w.authority

    def hour(self, node, att):
        """Una hora después: todos laten y `node` lo hace con la prueba que devuelva `att(llave, hora)`."""
        w = self.w
        w.t += A.HOUR
        w.beat_all([n for n in w.nodes if n is not node])
        at = int(w.t)
        text = peers._sealed_proof(w.authority.attest_pub, att(node.pub, at), attest.attest_aad("prod", node.pub, at))
        w.relay.beat(node, node.beat(at, "prod", attest=text))
        w.cycle()
        return w.authority.store.one("SELECT * FROM nodes WHERE node = ?", node.pub)

    def as_in(self, cloud):
        n = self.w.nodes[3]
        n.asn, n.country = cloud.asn, cloud.country
        return n

    def test_a_missing_issuer_is_downloaded_once_and_the_next_beat_is_verified(self):
        c = C.Azure(int(self.w.t))
        a, n = self.start(), self.as_in(c)
        a.roots["azure"] = c.ca.roots
        self.pages[C.AIA] = c.ca.mid

        def proof(node, at):
            c.at = at
            return fetch(c, node, at)
        self.assertEqual(self.hour(n, proof)["att_state"], "unverified")
        self.assertEqual(self.down, [C.AIA])
        self.assertEqual(self.hour(n, proof)["att_state"], "verified")
        self.hour(n, proof)
        self.assertEqual(self.down, [C.AIA])
        self.assertEqual(a.store.meta("trust_want"), {"aia": {}, "oracle": {}})

    def test_an_issuer_that_does_not_chain_is_not_kept(self):
        c = C.Azure(int(self.w.t))
        a, n = self.start(), self.as_in(c)
        a.roots["azure"] = c.ca.roots
        self.pages[C.AIA] = C.Ca(int(self.w.t)).mid

        def proof(node, at):
            c.at = at
            return fetch(c, node, at)
        for _ in range(3):
            self.assertEqual(self.hour(n, proof)["att_state"], "unverified")
        self.assertEqual((self.down, a.store.meta("trust_pool")), ([C.AIA], []))  # y no se insiste hasta mañana

    def test_oracle_roots_come_with_the_request_a_node_signed(self):
        c, asked = C.Oracle(int(self.w.t)), []

        def get_auth(url, headers):
            asked.append((url, headers))
            return c.root_list(c.ca.root, c.ca.mid)
        a, n = self.start(get_auth), self.as_in(c)

        def proof(node, at):
            index = self.w.published("network-panels.json", "panels")
            return fetch(c, node, at, oci=index.get("oci_roots_want") or [])
        self.assertEqual(self.hour(n, proof)["att_state"], "unverified")
        self.assertEqual(asked, [])                                       # aún nadie de allí firmó una petición
        self.assertEqual(self.w.published("network-panels.json", "panels")["oci_roots_want"], [c.region])
        self.hour(n, proof)
        ((url, headers),) = asked
        self.assertEqual(url, f"https://auth.{c.region}.oraclecloud.com{Q.OCI_ROOTS_PATH}")
        self.assertLessEqual(abs(A.authority._http_date(headers["Date"]) - self.w.t), 290)
        self.assertEqual(a.store.meta("oracle_roots")[c.region]["certs"], [C.b64(c.ca.root)])  # la intermedia no es raíz
        self.assertEqual(self.hour(n, proof)["att_state"], "verified")
        self.assertNotIn("oci_roots_want", self.w.published("network-panels.json", "panels"))
        roots = a.store.meta("oracle_roots")                             # al mes se piden otra vez, y mientras valen
        roots[c.region]["at"] -= A.authority.ORACLE_ROOTS_S
        with a.store.tx():
            a.store.set_meta("oracle_roots", roots)
        self.assertEqual(self.hour(n, proof)["att_state"], "verified")
        for _ in range(2):
            self.hour(n, proof)
        self.assertEqual(len(asked), 2)
        self.assertGreater(a.store.meta("oracle_roots")[c.region]["at"], self.w.t - 3 * 3600)

    def test_the_challenge_of_a_tpm_is_published_until_it_is_answered(self):
        c, memo = C.Tpm(int(self.w.t)), {}
        a, n = self.start(), self.as_in(c)
        a.roots["tpm"] = c.ca.roots

        def proof(node, at):
            index = self.w.published("network-panels.json", "panels")
            with mock.patch.multiple(tpmek, read=c.read, activate=c.activate):
                return cloudid.tpm("prod", node, at, (index.get("ek") or {}).get(node), memo)
        self.assertEqual(self.hour(n, proof)["att_state"], "unverified")
        index = self.w.published("network-panels.json", "panels")
        self.assertEqual((index["attest_more"], set(index["ek"])), (list(Q.PROVIDERS), {n.pub}))
        self.assertEqual(self.hour(n, proof)["att_state"], "verified")
        self.assertNotIn("ek", self.w.published("network-panels.json", "panels"))
        self.assertEqual(self.hour(n, proof)["att_state"], "verified")     # el mismo reto vale para los latidos siguientes
        self.assertEqual(a.store.one("SELECT COUNT(*) AS n FROM ek_challenges")["n"], 1)

    def test_the_pool_names_the_new_ones_from_the_date_the_master_signed(self):
        c = C.Alibaba(int(self.w.t))
        a, n = self.start(), self.w.nodes[3]
        a.roots["alibaba"] = c.roots
        for where, over in ((Q.ASNS, {"alibaba": {n.asn}}), (Q.ALIBABA_REGIONS, {"eu-central-1": n.country})):
            p = mock.patch.dict(where, over)                               # sin mudarlo: quien cambia de red espera días
            p.start()
            self.addCleanup(p.stop)

        def entry():
            self.assertEqual(self.hour(n, lambda node, at: fetch(c, node, at))["att_state"], "verified")
            return next(e for e in self.w.pool()["entries"] if e["node"] == n.pub)
        entry()
        self.assertNotIn("v", entry())
        with open(self.w.delegation) as f:
            d = consensus.unseal(json.load(f), A.MASTER_PUB)
        d["relay_from"] = datetime.fromtimestamp(self.w.t, timezone.utc).isoformat(timespec="seconds")
        with open(self.w.delegation, "w") as f:
            json.dump(consensus.seal(d, A.MASTER), f)
        self.assertEqual(entry()["v"], "alibaba")


class SharedVector(unittest.TestCase):
    def test_the_pool_with_every_provider(self):
        v = json.loads((HERE / "vectors" / "jury.json").read_text())["verified_pool"]
        self.assertEqual({p["v"] for p in v["pool"]} - set(jury.VERIFIED), {"other"})
        self.assertEqual(jury.pool_root(v["pool"]), v["pool_root"])
        self.assertEqual([jury.pool_entry(p).get("v") for p in v["pool"]], v["shown"])


if __name__ == "__main__":
    unittest.main()
