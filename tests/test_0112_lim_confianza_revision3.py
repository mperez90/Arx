"""0.1.2 · lim-confianza · tercera revisión de L3 (T1-T9): las PoC de la tercera ronda (poc3/poc_r3_*) y los
hallazgos sin PoC, convertidos en regresión: cada prueba PASA si el ataque FALLA."""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402

from arx import openpgp, zstd  # noqa: E402


class T2_TooManyRevocationsFailClosed(unittest.TestCase):
    """poc_r3_revcap: 1025 revocaciones basura delante (del llavero del disco) dejaban sin mirar la auténtica de la
    copia sellada, y la llave seguía valiendo."""

    def test_more_revocations_than_the_cap_and_the_key_does_not_count(self):
        k = _pgptest.Key(b"\x21" * 32)
        blob = b"\x99" + struct.pack(">H", len(k.body)) + k.body
        rev = k._sig(0x20, blob, 1_760_000_000, _pgptest._sub(29, b"\x02"))
        good = k.keyring()
        base = bytearray(k._sig(0x20, blob, 1_700_000_000, _pgptest._sub(29, b"\x02")))
        junk = b""
        for i in range(openpgp.MAX_REVOCATIONS + 1):
            s = bytearray(base)
            s[-3:] = (i + 1).to_bytes(3, "big")
            junk += bytes(s)
        t = time.process_time()
        merged = openpgp.merge_certs([good + junk, good + rev])
        self.assertTrue(not merged or merged[0].revoked_at is not None)
        self.assertEqual(merged, [])                       # cerrado: la llave no vale
        self.assertLess(time.process_time() - t, 5.0)       # y se decide sin hacer 1025 cuentas
        few = b"".join(bytes(bytearray(base[:-3]) + (i + 1).to_bytes(3, "big")) for i in range(3))
        ok = openpgp.merge_certs([good + few, good + rev])
        self.assertTrue(ok and ok[0].revoked_at is not None)   # por debajo del tope, la auténtica cuenta


def _zstd_long_block(nseq: int) -> bytes:
    """Una trama con UN bloque comprimido de `nseq` secuencias (tablas RLE: LL 1, OF 2 = desplazamiento 1, ML 52 =
    65539): cada secuencia regenera 65540 bytes desde unos pocos de entrada."""
    lits = b"a" * nseq
    seq = bytes([nseq, 0x54, 1, 2, 52])
    bits = 18 * nseq
    stream = (1 << bits).to_bytes((bits + 8) // 8, "little")
    block = bytes([nseq << 3]) + lits + seq + stream
    bh = (len(block) << 3) | (2 << 1) | 1
    return (0xFD2FB528).to_bytes(4, "little") + bytes([0x00, 0x50]) + bh.to_bytes(3, "little") + block


class T7_ZstdBlockMaximumSize(unittest.TestCase):
    def test_a_block_that_regenerates_more_than_128_kib_is_an_error(self):
        self.assertEqual(len(zstd.decompress(_zstd_long_block(1))), 65540)
        for n in (2, 3):
            with self.assertRaises(zstd.Error):
                zstd.decompress(_zstd_long_block(n))
        try:
            from compression import zstd as libzstd   # Python 3.14: libzstd dice lo mismo
        except ImportError:
            return
        self.assertEqual(len(libzstd.decompress(_zstd_long_block(1))), 65540)
        with self.assertRaises(Exception):
            libzstd.decompress(_zstd_long_block(2))

    def test_rle_literals_larger_than_a_block_are_refused_before_allocating(self):
        # literales RLE con cabecera de 3 octetos: 2^20 - 1 bytes a partir de uno
        size = (1 << 20) - 1
        hdr = 1 | (3 << 2) | ((size & 0xF) << 4)
        lit = bytes([hdr & 0xFF, (size >> 4) & 0xFF, (size >> 12) & 0xFF]) + b"x"
        block = lit + b"\x00"
        bh = (len(block) << 3) | (2 << 1) | 1
        frame = (0xFD2FB528).to_bytes(4, "little") + bytes([0x00, 0x50]) + bh.to_bytes(3, "little") + block
        with self.assertRaises(zstd.Error):
            zstd.decompress(frame)

    def test_a_small_window_bounds_the_block(self):
        # ventana de 1 KiB: un bloque crudo de 2 KiB no cabe
        data = b"z" * 2048
        bh = (len(data) << 3) | (0 << 1) | 1
        frame = (0xFD2FB528).to_bytes(4, "little") + bytes([0x00, 0x00]) + bh.to_bytes(3, "little") + data
        with self.assertRaises(zstd.Error):
            zstd.decompress(frame)


class T8_DigestSizeAndWeakKeys(unittest.TestCase):
    def test_minimum_digest_per_algorithm(self):
        import hashlib
        self.assertEqual(openpgp.MIN_DIGEST[31], 32)     # draft-17 §5.2.2: ≥256 bits también para ML-DSA-87+Ed448
        self.assertEqual(openpgp.MIN_DIGEST[28], 64)     # RFC 9580 §5.2.3.5: Ed448 sola, ≥512
        k = _pgptest.Key(b"\x31" * 32)
        certs = openpgp.read_keyring(k.keyring())
        data = b"payload"

        def sig_with(hash_id: int, hname: str) -> bytes:
            hashed = _pgptest._sub(2, struct.pack(">I", 1_750_000_000)) + \
                _pgptest._sub(33, b"\x04" + bytes.fromhex(k.fpr))
            head = bytes([4, 0x00, 22, hash_id]) + struct.pack(">H", len(hashed)) + hashed
            digest = hashlib.new(hname, data + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
            from arx import ed25519
            raw = ed25519.sign(k.seed, digest)
            unhashed = _pgptest._sub(16, bytes.fromhex(k.fpr[-16:]))
            return _pgptest._pkt(2, head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2]
                                 + _pgptest._mpi_bytes(raw[:32]) + _pgptest._mpi_bytes(raw[32:]))
        self.assertIsNotNone(openpgp.verify_bytes(sig_with(8, "sha256"), data, certs, now=1_760_000_000))
        # SHA-224 con Ed25519: la RFC 9580 manda rechazarla (antes se aceptaba: solo las compuestas lo miraban)
        self.assertIsNone(openpgp.verify_bytes(sig_with(11, "sha224"), data, certs, now=1_760_000_000))

    def test_small_order_ed448_is_not_a_key(self):
        from arx import ed448
        identity = b"\x01" + b"\x00" * 56                       # (0, 1)
        order2 = (ed448.P - 1).to_bytes(57, "little")         # (0, -1)
        order4 = b"\x00" * 56 + b"\x80"                         # (1, 0): x impar
        for pk in (identity, order2, order4):
            self.assertFalse(ed448.valid_public(pk), pk.hex()[:8])
        with open(os.path.join(HERE, "vectors", "pqc", "draft-openpgp-pqc-17-a4-pub.asc")) as f:
            cert = openpgp.read_keyring(f.read())[0]
        self.assertTrue(ed448.valid_public(cert.key.material[3]))
        # la llave compuesta con su mitad Ed448 cambiada por una de orden pequeño: no se puede fijar (la huella sí)
        body = bytearray(cert.key.body)
        body[10:10 + 57] = order4
        with self.assertRaises(openpgp.Error):
            openpgp._pubkey(bytes(body))
        self.assertEqual(len(openpgp._pubkey(bytes(body), strict=False).fpr), 64)

    def test_mldsa_with_null_t1_is_not_a_key(self):
        """Con t1 = 0 cualquiera firma: z = 0, sin pistas, c̃ = H(μ ‖ w1(0)). Se enseña que verifica y que la llave no
        se puede fijar."""
        import hashlib
        from arx import mldsa
        params = "ML-DSA-87"
        k, l_, _eta, _tau, lam, gamma1, _g2, omega = mldsa.PARAMS[params]
        pk = b"\x42" * 32 + b"\x00" * (320 * k)
        msg = b"cualquier cosa"
        mu = hashlib.shake_256(hashlib.shake_256(pk).digest(64) + bytes([0, 0]) + msg).digest(64)
        w1bits = ((mldsa.Q - 1) // (2 * _g2) - 1).bit_length()
        c_tilde = hashlib.shake_256(mu + b"\x00" * (32 * w1bits * k)).digest(lam // 4)
        zbits = (gamma1 - 1).bit_length() + 1
        z = b"".join(sum(gamma1 << (zbits * n) for n in range(256)).to_bytes(32 * zbits, "little")
                     for _ in range(l_))
        forged = c_tilde + z + b"\x00" * (omega + k)
        self.assertTrue(mldsa.verify(params, pk, msg, forged))   # por eso no se fija
        self.assertFalse(mldsa.valid_public(params, pk))
        with open(os.path.join(HERE, "vectors", "pqc", "draft-openpgp-pqc-17-a4-pub.asc")) as f:
            cert = openpgp.read_keyring(f.read())[0]
        self.assertTrue(mldsa.valid_public(params, cert.key.material[4]))
        body = bytearray(cert.key.body)
        body[10 + 57 + 32:] = b"\x00" * (len(body) - (10 + 57 + 32))
        with self.assertRaises(openpgp.Error):
            openpgp._pubkey(bytes(body))

    def test_small_order_ed25519_is_not_a_key(self):
        k = _pgptest.Key(b"\x31" * 32)
        body = bytearray(k.body)
        body[-32:] = b"\x01" + b"\x00" * 31                    # la identidad
        with self.assertRaises(openpgp.Error):
            openpgp._pubkey(bytes(body))
        self.assertIn(openpgp._pubkey(bytes(body), strict=False).fpr,
                      openpgp.keyring_fprs(_pgptest._pkt(6, bytes(body))))


class T4_SnapshotCacheChecksTheSignedSums(unittest.TestCase):
    """La caché persistente de snapshot (R9) se creía a sí misma: un Packages cambiado en disco (con un .deb con puerta
    trasera «en el índice de su momento») pasaba por firmado sin volver a tocar la red."""

    def setUp(self):
        import gzip
        import hashlib
        import tempfile
        from unittest import mock
        self.tmp = tempfile.mkdtemp(prefix="arx-t4-")
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        from arx.modules import snapshot
        self.snapshot = snapshot
        snapshot.clear()
        self.addCleanup(snapshot.clear)
        self.key = _pgptest.Key(b"\x44" * 32)
        self.certs = openpgp.read_keyring(self.key.keyring())

        def index(sha: str, size: int) -> bytes:
            return gzip.compress((f"Package: openssh-server\nVersion: 1:9.2p1-1\nArchitecture: amd64\n"
                                  f"Filename: pool/main/o/openssh/x.deb\nSize: {size}\nSHA256: {sha}\n\n").encode())
        self.index = index
        self.good = index(hashlib.sha256(b"good deb").hexdigest(), 8)
        rel = (f"Origin: Debian\nCodename: bookworm\nSHA256:\n"
               f" {hashlib.sha256(self.good).hexdigest()} {len(self.good)} main/binary-amd64/Packages.gz\n")
        self.base = "https://snapshot.debian.org/archive/debian/20240101T000000Z"
        self.files = {f"{self.base}/dists/bookworm/InRelease": self.key.clearsign(rel),
                      f"{self.base}/dists/bookworm/main/binary-amd64/Packages.gz": self.good}
        self.cand = {"base": self.base, "suite": "bookworm", "comp": "main", "arch": "amd64"}

    def _record(self, online: bool):
        from unittest import mock
        get = (lambda url, limit, budget=None: self.files.get(url)) if online else (lambda *a, **k: None)
        with mock.patch.object(self.snapshot, "_get", get):
            self.snapshot.clear()
            return self.snapshot._signed_record(self.cand, self.certs, "openssh-server", "1:9.2p1-1", "amd64",
                                                [10 ** 9])

    def test_a_tampered_cached_index_is_not_believed(self):
        import glob
        import hashlib
        rec = self._record(online=True)
        self.assertEqual(rec["sha256"], hashlib.sha256(b"good deb").hexdigest())
        self.assertEqual(self._record(online=False)["sha256"], rec["sha256"])     # de la caché, sin red
        cached = glob.glob(os.path.join(self.tmp, "snapshot-cache", "*_Packages.gz"))[0]
        evil = self.index(hashlib.sha256(b"backdoored deb").hexdigest(), 14)
        with open(cached, "wb") as f:
            f.write(evil)
        self.assertIsNone(self._record(online=False))                             # no se cree
        self.assertFalse(os.path.exists(cached))                                  # y se borra
        self.assertEqual(self._record(online=True)["sha256"], rec["sha256"])      # se vuelve a bajar

    def test_a_tampered_cached_inrelease_is_not_believed(self):
        import glob
        self.assertIsNotNone(self._record(online=True))
        ir = glob.glob(os.path.join(self.tmp, "snapshot-cache", "*_InRelease"))[0]
        with open(ir, "rb") as f:
            raw = f.read()
        with open(ir, "wb") as f:
            f.write(raw.replace(b"bookworm", b"bookwurm"))
        self.assertIsNone(self._record(online=False))

    def test_the_index_swapped_after_reading_it_in_the_same_pass(self):
        import glob
        import hashlib
        from unittest import mock
        with mock.patch.object(self.snapshot, "_get", lambda url, limit, budget=None: self.files.get(url)):
            self.snapshot.clear()
            args = (self.cand, self.certs, "openssh-server", "1:9.2p1-1", "amd64", [10 ** 9])
            self.assertIsNotNone(self.snapshot._signed_record(*args))
            cached = glob.glob(os.path.join(self.tmp, "snapshot-cache", "*_Packages.gz"))[0]
            with open(cached, "wb") as f:
                f.write(self.index(hashlib.sha256(b"backdoored deb").hexdigest(), 14))
            self.assertIsNone(self.snapshot._signed_record(*args))


if __name__ == "__main__":
    unittest.main()
