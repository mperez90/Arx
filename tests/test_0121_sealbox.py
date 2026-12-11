"""rc11 · sealbox: X25519, HKDF y ChaCha20-Poly1305 con los vectores de sus RFC, y la caja de muestras por jurado."""
import os
import sys
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import sealbox  # noqa: E402

h = bytes.fromhex
LADIES = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")


class RfcVectors(unittest.TestCase):
    def test_x25519_rfc7748_5_2(self):
        self.assertEqual(sealbox.x25519(
            h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        self.assertEqual(sealbox.x25519(
            h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")).hex(),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")

    def test_x25519_iterated_1_and_1000(self):
        k = u = sealbox.BASE
        for i in range(1, 1001):
            k, u = sealbox.x25519(k, u), k
            if i == 1:
                self.assertEqual(k.hex(), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        self.assertEqual(k.hex(), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")

    def test_x25519_dh_rfc7748_6_1(self):
        a_sec = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        b_sec = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        a_pub, b_pub = sealbox.x25519_keypair(a_sec)[1], sealbox.x25519_keypair(b_sec)[1]
        self.assertEqual(a_pub.hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(b_pub.hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(sealbox.shared(a_sec, b_pub).hex(), k)
        self.assertEqual(sealbox.shared(b_sec, a_pub).hex(), k)

    def test_small_order_point_is_refused(self):
        for bad in (bytes(32), (1).to_bytes(32, "little")):
            with self.assertRaises(ValueError):
                sealbox.shared(os.urandom(32), bad)

    def test_bit_255_of_the_point_is_ignored(self):
        k = os.urandom(32)
        u = bytearray(h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
        plain = sealbox.x25519(k, bytes(u))
        u[31] |= 0x80
        self.assertEqual(sealbox.x25519(k, bytes(u)), plain)

    def test_wrapping_for_a_small_order_key_is_refused(self):
        with self.assertRaises(ValueError):
            sealbox.wrap_key(os.urandom(32), "prod", "c" * 64, "0" * 64, "ab" * 32, "00" * 32)

    def test_hkdf_rfc5869_case_1(self):
        okm = sealbox.hkdf(b"\x0b" * 22, h("000102030405060708090a0b0c"), h("f0f1f2f3f4f5f6f7f8f9"), 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_chacha20_rfc8439_2_4_2(self):
        key = bytes(range(32))
        ct = sealbox.chacha20(key, 1, h("000000000000004a00000000"), LADIES)
        self.assertEqual(ct.hex(), "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593da"
                                   "bcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16"
                                   "ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d")

    def test_poly1305_rfc8439_2_5_2(self):
        tag = sealbox.poly1305(h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                               b"Cryptographic Forum Research Group")
        self.assertEqual(tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_aead_rfc8439_2_8_2(self):
        key = bytes(range(0x80, 0xA0))
        nonce, aad = h("070000004041424344454647"), h("50515253c0c1c2c3c4c5c6c7")
        blob = sealbox.aead_encrypt(key, nonce, LADIES, aad)
        self.assertEqual(blob[:-16].hex(),
                         "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69"
                         "da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad67594"
                         "5585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
        self.assertEqual(blob[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(sealbox.aead_decrypt(key, nonce, blob, aad), LADIES)

    def test_aead_rejects_any_change_before_decrypting(self):
        key, nonce = os.urandom(32), bytes(12)
        blob = sealbox.aead_encrypt(key, nonce, b"payload", b"ctx")
        for bad_blob, bad_aad in ((blob[:-1] + bytes([blob[-1] ^ 1]), b"ctx"), (bytes([blob[0] ^ 1]) + blob[1:], b"ctx"),
                                  (blob, b"other"), (blob[:10], b"ctx")):
            with self.assertRaises(ValueError):
                sealbox.aead_decrypt(key, nonce, bad_blob, bad_aad)


class SampleBox(unittest.TestCase):
    def setUp(self):
        self.x_sec, x_pub = sealbox.x25519_keypair()
        self.x_hex = x_pub.hex()
        self.juror = "ab" * 32
        self.data = b"\x7fELF" + os.urandom(3000)

    def _boxed(self, net="prod", case="c" * 64):
        key, blob, sha = sealbox.encrypt_sample(self.data, net, case)
        return key, blob, sha, sealbox.wrap_key(key, net, case, sha, self.juror, self.x_hex)

    def test_the_juror_opens_its_own_sample(self):
        _key, blob, sha, wrap = self._boxed()
        key = sealbox.unwrap_key(wrap, self.x_sec, "prod", "c" * 64, sha, self.juror)
        self.assertEqual(sealbox.decrypt_sample(key, blob, "prod", "c" * 64, sha), self.data)

    def test_another_juror_or_case_or_net_cannot(self):
        _key, blob, sha, wrap = self._boxed()
        other_sec, _ = sealbox.x25519_keypair()
        for args in ((wrap, other_sec, "prod", "c" * 64, sha, self.juror),        # otra llave
                     (wrap, self.x_sec, "lab", "c" * 64, sha, self.juror),         # otra red
                     (wrap, self.x_sec, "prod", "d" * 64, sha, self.juror),        # otro caso
                     (wrap, self.x_sec, "prod", "c" * 64, sha, "cd" * 32)):        # a nombre de otro jurado
            with self.assertRaises(ValueError):
                sealbox.unwrap_key(*args)

    def test_a_sample_moved_to_another_case_does_not_open(self):
        key, blob, sha, _wrap = self._boxed()
        with self.assertRaises(ValueError):
            sealbox.decrypt_sample(key, blob, "prod", "d" * 64, sha)

    def test_the_hash_must_be_the_announced_one(self):
        key, blob, sha, _wrap = self._boxed()
        with self.assertRaises(ValueError):   # AAD atada al sha anunciado: otro sha no abre
            sealbox.decrypt_sample(key, blob, "prod", "c" * 64, "0" * 64)

    def test_size_limits(self):
        with self.assertRaises(ValueError):
            sealbox.encrypt_sample(b"x" * (sealbox.MAX_SAMPLE + 1), "prod", "c" * 64)
        with self.assertRaises(ValueError):
            sealbox.unwrap_key({"eph": "00" * 32, "key": "00" * 10}, self.x_sec, "prod", "c" * 64, "0" * 64, self.juror)


if __name__ == "__main__":
    unittest.main()
