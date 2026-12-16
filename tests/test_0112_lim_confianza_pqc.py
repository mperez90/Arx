"""0.1.2 · lim-confianza · revisión de L3: la firma poscuántica de Rocky Linux 9.9 (ML-DSA-87 + Ed448, la llave «PQC»).

Solo verificación, en Python puro, comprobada con vectores oficiales:
  · Ed448 (RFC 8032 §5.2): los de la RFC 8032 §7.4 (con y sin contexto);
  · ML-DSA (FIPS 204): la batería entera de NIST ACVP que no es preHash (ML-DSA-sigVer-FIPS204: 44, 65 y 87;
    externa pura con contexto, interna y μ externo: 135 casos), en vectors/pqc/acvp-mldsa-sigver.json.gz;
  · la composición de OpenPGP (draft-ietf-openpgp-pqc-17, algoritmo 31): la llave y la firma separada de su apéndice A.4;
  · y la de verdad: la llave RPM-GPG-KEY-PQC-Rocky-9 que trae Rocky 9.9 (sus dos autofirmas, de Rocky, verifican).
Los paquetes de Rocky 9.9 aún llevan solo la firma RSA (etiquetas 268/269/273, visto en la VM): cuando lleguen
paquetes con RPMTAG_OPENPGP v6 compuesta, se comprueban con esto."""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from arx import ed448, mldsa, openpgp  # noqa: E402

VEC = os.path.join(HERE, "vectors", "pqc")


class Ed448(unittest.TestCase):
    def test_rfc8032_vectors(self):
        with open(os.path.join(VEC, "rfc8032-ed448.json")) as f:
            cases = json.load(f)["tests"]
        self.assertGreaterEqual(len(cases), 9)
        for c in cases:
            pub, msg, sig = (bytes.fromhex(c.get(k, "")) for k in ("public_key", "message", "signature"))
            ctx = bytes.fromhex(c.get("context", ""))
            self.assertTrue(ed448.verify(pub, msg, sig, ctx), c["name"])
            self.assertFalse(ed448.verify(pub, msg + b"x", sig, ctx), c["name"])
            bad = bytearray(sig)
            bad[60] ^= 1
            self.assertFalse(ed448.verify(pub, msg, bytes(bad), ctx), c["name"])
            if ctx:
                self.assertFalse(ed448.verify(pub, msg, sig), c["name"])   # otro contexto, otra firma


class MLDSA(unittest.TestCase):
    def test_nist_acvp_sigver(self):
        """Tercera revisión de L3 (T8): la batería ENTERA de ACVP que no es preHash (135 casos: 44, 65 y 87; interfaz
        externa pura con contexto, interna y μ externo), en el repositorio (comprimida: los mensajes son aleatorios)."""
        with gzip.open(os.path.join(VEC, "acvp-mldsa-sigver.json.gz"), "rt") as f:
            groups = json.load(f)["groups"]
        n = 0
        for g in groups:
            ps = g["parameterSet"]
            for c in g["tests"]:
                pk, sig = bytes.fromhex(c["pk"]), bytes.fromhex(c["signature"])
                if g["signatureInterface"] == "external":
                    got = mldsa.verify(ps, pk, bytes.fromhex(c["message"]), sig, bytes.fromhex(c["context"]))
                elif g["externalMu"]:
                    got = mldsa.verify_internal(ps, pk, b"", sig, mu=bytes.fromhex(c["mu"]))
                else:
                    got = mldsa.verify_internal(ps, pk, bytes.fromhex(c["message"]), sig)
                self.assertEqual(got, c["testPassed"], (g["tgId"], c["tcId"], c["reason"]))
                n += 1
        self.assertEqual(n, 135)

    def test_malformed_input_is_rejected_not_raised(self):
        self.assertFalse(mldsa.verify("ML-DSA-87", b"\0" * 2592, b"m", b"\0" * 4627))
        self.assertFalse(mldsa.verify("ML-DSA-87", b"\0" * 10, b"m", b"\0" * 10))
        self.assertFalse(mldsa.verify("ML-DSA-99", b"", b"", b""))


class CompositeOpenPGP(unittest.TestCase):
    def test_draft_a4_key_and_detached_signature(self):
        with open(os.path.join(VEC, "draft-openpgp-pqc-17-a4-pub.asc")) as f:
            certs = openpgp.read_keyring(f.read())
        self.assertEqual(certs[0].fpr, "0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20")
        self.assertEqual((certs[0].key.algo, certs[0].key.material[0]), (31, "pqc"))
        with open(os.path.join(VEC, "draft-openpgp-pqc-17-a4-detached.asc")) as f:
            sig = openpgp.dearmor(f.read(), "SIGNATURE")
        ok = openpgp.verify_bytes(sig, openpgp.canonical_text("Testing\n"), certs, now=1_800_000_000, text=True)
        self.assertIsNotNone(ok)
        self.assertIsNone(openpgp.verify_bytes(sig, openpgp.canonical_text("Testinh\n"), certs, now=1_800_000_000,
                                               text=True))

    def test_rockys_real_pqc_key(self):
        with open(os.path.join(VEC, "RPM-GPG-KEY-PQC-Rocky-9")) as f:
            raw = f.read()
        certs = openpgp.read_keyring(raw)
        self.assertEqual(len(certs), 1)
        c = certs[0]
        self.assertEqual((c.key.version, c.key.algo, c.key.material[0]), (6, 31, "pqc"))
        self.assertIn("Rocky Linux 9", c.uids[0])            # su autofirma de identidad verificó (ML-DSA y Ed448)
        # una autofirma con un solo bit cambiado en su mitad ML-DSA ya no vale: sin autofirma válida no hay llave
        blob = bytearray(openpgp.dearmor(raw, "PUBLIC KEY BLOCK"))
        pkts = []
        for tag, body in openpgp.packets(bytes(blob)):
            pkts.append((tag, body))
        rebuilt = b""
        for tag, body in pkts:
            if tag == 2:
                body = body[:-100] + bytes([body[-100] ^ 1]) + body[-99:]
            n = len(body)
            rebuilt += bytes([0xC0 | tag, 255]) + n.to_bytes(4, "big") + body
        self.assertEqual(openpgp.read_keyring(rebuilt), [])

    def test_a_composite_signature_needs_both_halves(self):
        """La mitad Ed448 sola (o la ML-DSA sola) no basta."""
        with open(os.path.join(VEC, "draft-openpgp-pqc-17-a4-pub.asc")) as f:
            certs = openpgp.read_keyring(f.read())
        with open(os.path.join(VEC, "draft-openpgp-pqc-17-a4-detached.asc")) as f:
            sig = bytearray(openpgp.dearmor(f.read(), "SIGNATURE"))
        for pos in (len(sig) - 4627 - 50, len(sig) - 50):      # dentro de la firma Ed448, dentro de la ML-DSA
            bad = bytes(sig[:pos]) + bytes([sig[pos] ^ 1]) + bytes(sig[pos + 1:])
            self.assertIsNone(openpgp.verify_bytes(bad, openpgp.canonical_text("Testing\n"), certs,
                                                   now=1_800_000_000, text=True))


if __name__ == "__main__":
    unittest.main()
