"""0.1.2 · canarios (revisión de la pista, R1): firmas RSA ciegas (RFC 9474, RSABSSA-SHA384-PSS-Randomized). La firma
final es RSA-PSS estándar: el Worker la verifica con WebCrypto (OpenSSL), una implementación independiente; los
vectores de aquí (tests/vectors/blindsig.json, con una llave SOLO de pruebas) los comprueba canary.test.mjs.
Regenerar: ARX_REGEN_VECTORS=1."""
import base64
import json
import os
import unittest
from pathlib import Path

os.environ["ARX_LANG"] = "es"

from arx import blindsig as bs  # noqa: E402

VECTORS = Path(__file__).parent / "vectors" / "blindsig.json"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class Blind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("ARX_REGEN_VECTORS") == "1" or not VECTORS.exists():
            key = bs.generate(2048)
            out = {"note": "RFC 9474 RSABSSA-SHA384-PSS-Randomized; llave SOLO de pruebas", "jwk": bs.jwk(key),
                   "key": {k: hex(v) for k, v in key.items()}, "sigs": []}
            for i in range(3):
                msg = bs.prepare(f"ticket-{i}".encode())
                blinded, inv = bs.blind(bs.public(key), msg)
                sig = bs.finalize(bs.public(key), msg, bs.blind_sign(key, blinded), inv)
                out["sigs"].append({"msg": _b64(msg), "sig": _b64(sig)})
            bad = bytearray(base64.b64decode(out["sigs"][0]["sig"]))
            bad[10] ^= 1
            out["bad"] = {"msg": out["sigs"][0]["msg"], "sig": _b64(bytes(bad))}
            VECTORS.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
        v = json.loads(VECTORS.read_text())
        cls.v = v
        cls.key = {k: int(x, 16) for k, x in v["key"].items()}

    def test_roundtrip_and_unlinkability(self):
        pk = bs.public(self.key)
        msg = bs.prepare(b"canary ticket")
        blinded, inv = bs.blind(pk, msg)
        self.assertNotIn(msg, blinded)
        blinded2, _ = bs.blind(pk, msg)
        self.assertNotEqual(blinded, blinded2)             # el mismo mensaje, cegado distinto cada vez
        sig = bs.finalize(pk, msg, bs.blind_sign(self.key, blinded), inv)
        self.assertTrue(bs.verify(pk, msg, sig))
        self.assertFalse(bs.verify(pk, msg + b"x", sig))
        self.assertNotIn(sig, bs.blind_sign(self.key, blinded))   # la autoridad no ve la firma final

    def test_vectors_verify(self):
        pk = bs.public(self.key)
        for s in self.v["sigs"]:
            self.assertTrue(bs.verify(pk, base64.b64decode(s["msg"]), base64.b64decode(s["sig"])))
        self.assertFalse(bs.verify(pk, base64.b64decode(self.v["bad"]["msg"]), base64.b64decode(self.v["bad"]["sig"])))

    def test_bad_inputs(self):
        pk = bs.public(self.key)
        with self.assertRaises(ValueError):
            bs.blind_sign(self.key, b"\x00" * 10)
        with self.assertRaises(ValueError):
            bs.blind_sign(self.key, b"\xff" * 256)           # fuera de rango
        msg = bs.prepare(b"m")
        blinded, inv = bs.blind(pk, msg)
        with self.assertRaises(ValueError):
            bs.finalize(pk, msg + b"other", bs.blind_sign(self.key, blinded), inv)
        with self.assertRaises(ValueError):
            bs.generate(1024)


if __name__ == "__main__":
    unittest.main()
