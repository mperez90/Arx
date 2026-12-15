"""0.1.2 · pista «cuentas» · 01-M3: verificar passkeys (WebAuthn) en Python puro.

Los vectores de tests/vectors/webauthn.json son los de la propia especificación (W3C Web Authentication nivel 3,
sección 16: 16.2 «ES256 Credential with No Attestation» y 16.11 «Packed Attestation with Ed25519 Credential»), copiados
tal cual (solo lo público). El autenticador de mentira de este fichero firma con Ed25519 como lo haría uno de verdad;
lo usan también las pruebas de la consola (tests/test_0112_cuentas_consola.py).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import ed25519, webauthn  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "vectors", "webauthn.json"), encoding="utf-8") as _f:
    W3C = json.load(_f)
H = bytes.fromhex
ORIGINS = {W3C["origin"]}
RP = W3C["rp_id"]


# ── un CBOR de juguete y un autenticador de mentira ──────────────────────────
def cbor(v) -> bytes:
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise ValueError(n)
    if isinstance(v, bool):
        return bytes([0xF5 if v else 0xF4])
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(type(v))


class FakeAuthenticator:
    """Una passkey Ed25519: crea la credencial y firma entradas como pide la especificación (§6.3)."""

    def __init__(self, tag="passkey", rp_id="localhost", origin="http://localhost:8446", uv=True):
        self.secret = hashlib.sha256(f"arx test passkey {tag}, not a secret".encode()).digest()
        self.public = ed25519.public_key(self.secret)
        self.cred_id = hashlib.sha256(self.public).digest()
        self.rp_id, self.origin, self.count = rp_id, origin, 0
        self.flags = webauthn.FLAG_UP | (webauthn.FLAG_UV if uv else 0)

    def _client(self, kind, challenge, origin=None, **extra) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge if isinstance(challenge, str) else webauthn.b64u(challenge),
                           "origin": origin or self.origin, "crossOrigin": False, **extra}).encode()

    def _auth_data(self, flags, attested=b"") -> bytes:
        return hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count) + attested

    def create(self, challenge, origin=None) -> dict:
        """Lo que el navegador manda al terminar `navigator.credentials.create()` (en base64url)."""
        cose = cbor({1: 1, 3: -8, -1: 6, -2: self.public})
        attested = bytes(16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + cose
        att = cbor({"fmt": "none", "attStmt": {}, "authData": self._auth_data(self.flags | webauthn.FLAG_AT, attested)})
        return {"clientDataJSON": webauthn.b64u(self._client("webauthn.create", challenge, origin)),
                "attestationObject": webauthn.b64u(att)}

    def get(self, challenge, origin=None, flags=None, bump=True) -> dict:
        """Lo que manda al terminar `navigator.credentials.get()`."""
        if bump and self.count:
            self.count += 1
        client = self._client("webauthn.get", challenge, origin)
        auth = self._auth_data(self.flags if flags is None else flags)
        sig = ed25519.sign(self.secret, auth + hashlib.sha256(client).digest())
        return {"id": webauthn.b64u(self.cred_id), "clientDataJSON": webauthn.b64u(client),
                "authenticatorData": webauthn.b64u(auth), "signature": webauthn.b64u(sig)}


def register(auth: FakeAuthenticator, challenge=b"c" * 32, **kw) -> dict:
    made = auth.create(challenge)
    return webauthn.verify_registration(webauthn.unb64u(made["clientDataJSON"]), webauthn.unb64u(made["attestationObject"]),
                                        challenge, {auth.origin}, auth.rp_id, **kw)


def assertion(cred: dict, auth: FakeAuthenticator, challenge=b"d" * 32, origins=None, rp_id=None, require_uv=True, **kw):
    got = auth.get(challenge, **kw)
    return webauthn.verify_assertion(cred, webauthn.unb64u(got["clientDataJSON"]), webauthn.unb64u(got["authenticatorData"]),
                                     webauthn.unb64u(got["signature"]), challenge, origins or {auth.origin},
                                     rp_id or auth.rp_id, require_uv=require_uv)


class SpecVectors(unittest.TestCase):
    def creds(self):
        out = {}
        for name, v in W3C["vectors"].items():
            r = v["registration"]
            out[name] = webauthn.verify_registration(H(r["clientDataJSON"]), H(r["attestationObject"]), H(r["challenge"]),
                                                     ORIGINS, RP, require_uv=False)
        return out

    def check(self, name, cred=None, **change):
        a = dict(W3C["vectors"][name]["authentication"])
        a.update(change)
        return webauthn.verify_assertion(cred or self.creds()[name], H(a["clientDataJSON"]), H(a["authenticatorData"]),
                                         H(a["signature"]), H(a["challenge"]), change.get("origins", ORIGINS),
                                         change.get("rp_id", RP), require_uv=change.get("require_uv", False))

    def test_registration_gives_the_credential_of_the_vector(self):
        creds = self.creds()
        self.assertEqual({n: c["alg"] for n, c in creds.items()}, {"none.ES256": "ES256", "packed.EdDSA": "EdDSA"})
        for name, c in creds.items():
            self.assertEqual(c["id"], webauthn.b64u(H(W3C["vectors"][name]["registration"]["credential_id"])))
            self.assertTrue(c["flags"] & webauthn.FLAG_UP and c["flags"] & webauthn.FLAG_AT)

    def test_the_assertions_verify(self):
        for name in W3C["vectors"]:
            self.assertEqual(self.check(name)["sign_count"], 0, name)

    def test_they_carry_no_user_verification_and_a_console_that_demands_it_refuses_them(self):
        for name in W3C["vectors"]:
            with self.assertRaisesRegex(webauthn.Bad, "verification"):
                self.check(name, require_uv=True)

    def test_anything_changed_is_refused(self):
        for name in W3C["vectors"]:
            a = W3C["vectors"][name]["authentication"]
            def flip(hx):
                return hx[:-1] + ("0" if hx[-1] != "0" else "1")
            for why, change in (("challenge", {"challenge": "00" * 32}),
                                ("origin", {"origins": {"https://evil.example"}}),
                                ("rpId", {"rp_id": "evil.example"}),
                                ("signature", {"signature": flip(a["signature"])}),
                                ("signature", {"authenticatorData": a["authenticatorData"][:-2] + "01"}),
                                ("type", {"clientDataJSON": W3C["vectors"][name]["registration"]["clientDataJSON"],
                                          "challenge": W3C["vectors"][name]["registration"]["challenge"]})):
                with self.assertRaises(webauthn.Bad, msg=f"{name} {why}") as cm:
                    self.check(name, **change)
                self.assertIn(why, str(cm.exception), f"{name} {why}")
            other = "none.ES256" if name == "packed.EdDSA" else "packed.EdDSA"
            with self.assertRaises(webauthn.Bad):
                self.check(name, cred=self.creds()[other])

    def test_setting_the_verified_bit_by_hand_breaks_the_signature(self):
        for name in W3C["vectors"]:
            a = W3C["vectors"][name]["authentication"]["authenticatorData"]
            forged = a[:64] + "%02x" % (int(a[64:66], 16) | webauthn.FLAG_UV) + a[66:]
            with self.assertRaisesRegex(webauthn.Bad, "signature"):
                self.check(name, authenticatorData=forged, require_uv=True)


class APasskeyOfOurOwn(unittest.TestCase):
    def test_register_and_sign_in_with_user_verification(self):
        a = FakeAuthenticator()
        cred = register(a)
        self.assertEqual((cred["alg"], cred["public"]), ("EdDSA", a.public.hex()))
        self.assertTrue(assertion(cred, a)["flags"] & webauthn.FLAG_UV)

    def test_without_the_pin_or_the_touch(self):
        a = FakeAuthenticator(uv=False)
        with self.assertRaisesRegex(webauthn.Bad, "verification"):
            register(a)
        cred = register(a, require_uv=False)
        with self.assertRaisesRegex(webauthn.Bad, "verification"):
            assertion(cred, a)
        with self.assertRaisesRegex(webauthn.Bad, "presence"):
            assertion(cred, a, flags=0, require_uv=False)

    def test_a_signature_for_another_site_or_from_a_frame(self):
        a = FakeAuthenticator()
        cred = register(a)
        with self.assertRaisesRegex(webauthn.Bad, "origin"):
            assertion(cred, a, origin="http://localhost.evil.example:8446")
        with self.assertRaisesRegex(webauthn.Bad, "origin"):
            assertion(cred, a, origins={"https://console.example"})
        got = a.get(b"d" * 32)
        framed = json.loads(webauthn.unb64u(got["clientDataJSON"]))
        framed["crossOrigin"] = True
        with self.assertRaisesRegex(webauthn.Bad, "crossOrigin"):
            webauthn.verify_assertion(cred, json.dumps(framed).encode(), webauthn.unb64u(got["authenticatorData"]),
                                      webauthn.unb64u(got["signature"]), b"d" * 32, {a.origin}, a.rp_id)

    def test_a_challenge_is_the_one_we_gave(self):
        a = FakeAuthenticator()
        cred = register(a)
        got = a.get(b"e" * 32)
        with self.assertRaisesRegex(webauthn.Bad, "challenge"):
            webauthn.verify_assertion(cred, webauthn.unb64u(got["clientDataJSON"]),
                                      webauthn.unb64u(got["authenticatorData"]), webauthn.unb64u(got["signature"]),
                                      b"f" * 32, {a.origin}, a.rp_id)

    def test_a_counter_that_does_not_advance_is_a_cloned_key(self):
        a = FakeAuthenticator()
        a.count = 5
        cred = register(a)
        cred["sign_count"] = assertion(cred, a)["sign_count"]
        self.assertEqual(cred["sign_count"], 6)
        with self.assertRaisesRegex(webauthn.Bad, "cloned"):
            assertion(cred, a, bump=False)                       # la copia va por detrás
        self.assertEqual(assertion(cred, a)["sign_count"], 7)

    def test_synced_passkeys_always_say_zero(self):
        a = FakeAuthenticator()
        cred = register(a)
        for _ in range(3):
            self.assertEqual(assertion(cred, a)["sign_count"], 0)

    def test_another_key_does_not_sign_for_this_credential(self):
        a, b = FakeAuthenticator("una"), FakeAuthenticator("otra")
        cred = register(a)
        with self.assertRaisesRegex(webauthn.Bad, "signature"):
            assertion(cred, b)


class StrictDecoding(unittest.TestCase):
    def test_cbor_round_trip_of_what_an_authenticator_sends(self):
        v = {"fmt": "none", "attStmt": {}, "authData": b"\x00" * 40, 1: -7, -2: [1, 2, True, False]}
        self.assertEqual(webauthn.cbor_decode(cbor(v)), v)

    def test_cbor_that_is_not_plain_is_refused(self):
        for bad in (b"", b"\x5f\x41\x00\xff",            # cadena de longitud indefinida
                    b"\xbf\xff",                        # mapa indefinido
                    b"\xa2\x01\x02\x01\x03",            # clave repetida
                    b"\xa1\x80\x01",                    # una lista como clave
                    b"\xfb" + b"\x00" * 8,              # coma flotante
                    b"\xc0\x00",                        # etiqueta
                    b"\x5a\xff\xff\xff\xff",            # una cadena de 4 GB que no está
                    b"\x00\x00",                        # bytes de sobra
                    b"\x81" * 64 + b"\x00",             # listas dentro de listas sin fin
                    b"\x98\xff" + b"\x00" * 255):       # más elementos de los que manda nadie
            with self.assertRaises(webauthn.Bad, msg=bad[:8].hex()):
                webauthn.cbor_decode(bad)
        with self.assertRaises(webauthn.Bad):
            webauthn.cbor_decode(b"\x00" * (webauthn.MAX_CBOR + 1))
        with self.assertRaises(webauthn.Bad):
            webauthn.cbor_decode("texto")

    def test_keys_that_are_not_on_their_curve(self):
        x = bytes.fromhex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
        y = bytes.fromhex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
        self.assertEqual(webauthn.cose_public({1: 2, 3: -7, -1: 1, -2: x, -3: y})["alg"], "ES256")
        for bad in ({1: 2, 3: -7, -1: 1, -2: x, -3: bytes(32)},            # fuera de la curva
                    {1: 2, 3: -7, -1: 2, -2: x, -3: y},                   # P-384 dicho con una clave de P-256
                    {1: 2, 3: -257, -1: 1, -2: x, -3: y},                 # RS256: no
                    {1: 1, 3: -8, -1: 6, -2: bytes(32)},                  # Ed25519 de orden pequeño
                    {1: 1, 3: -8, -1: 6, -2: x + y}, {}, None, [1, 2]):
            with self.assertRaises(webauthn.Bad, msg=str(bad)[:40]):
                webauthn.cose_public(bad)

    def test_authenticator_data_is_exactly_what_it_says(self):
        a = FakeAuthenticator()
        good = webauthn.unb64u(a.get(b"d" * 32)["authenticatorData"])
        self.assertEqual(webauthn.parse_auth_data(good)["flags"], a.flags)
        for bad in (good[:36], good + b"\x00", b"", good[:32] + bytes([a.flags | webauthn.FLAG_AT]) + good[33:]):
            with self.assertRaises(webauthn.Bad):
                webauthn.parse_auth_data(bad)

    def test_client_data_that_is_not_json_or_base64url_that_is_not(self):
        a = FakeAuthenticator()
        cred = register(a)
        got = a.get(b"d" * 32)
        for bad in (b"\xff\xfe", b"[]", b"null", b"{" * 5000):
            with self.assertRaises(webauthn.Bad):
                webauthn.verify_assertion(cred, bad, webauthn.unb64u(got["authenticatorData"]),
                                          webauthn.unb64u(got["signature"]), b"d" * 32, {a.origin}, a.rp_id)
        for bad in ("con espacios", "más+barra/", "é", 7, None, "A" * 9000):
            with self.assertRaises(webauthn.Bad):
                webauthn.unb64u(bad)
        self.assertEqual(webauthn.unb64u(webauthn.b64u(b"\x00\xff\x10")), b"\x00\xff\x10")


if __name__ == "__main__":
    unittest.main()
