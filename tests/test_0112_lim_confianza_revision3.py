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


def _openssl_ca_and_leaf(d: str, host: str):
    """Una CA «del sistema» puesta por root y un certificado de `host` firmado por ella (con el openssl del sistema).
    None si no hay openssl."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    cnf = os.path.join(d, "leaf.cnf")
    with open(cnf, "w") as f:
        f.write(f"[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:{host}\n"
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
                "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier=hash\n")

    def run(*a):
        subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True, timeout=60)
    try:
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
            "-subj", "/CN=Root CA puesta por root", "-config", cnf, "-extensions", "ca")
        run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", f"/CN={host}",
            "-config", cnf)
        run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out",
            "leaf.pem", "-days", "2", "-extfile", cnf, "-extensions", "ext")
    except (OSError, subprocess.SubprocessError):
        return None
    return os.path.join(d, "ca.pem"), os.path.join(d, "leaf.pem"), os.path.join(d, "leaf.key")


class T5_LaunchpadOverArxsOwnTLS(unittest.TestCase):
    def test_the_embedded_roots_are_the_pinned_ones_and_nothing_else(self):
        from arx import tlspin
        roots = tlspin.roots()
        self.assertEqual(len(roots), 5)
        self.assertEqual({tlspin.spki_pin(d) for d in roots}, set(tlspin.PINS))
        names = {dict(x[0] for x in c["subject"])["commonName"] for c in tlspin.context().get_ca_certs()}
        self.assertEqual(names, {"ISRG Root X1", "ISRG Root X2", "Root YR", "Root YE", "DigiCert Global Root G2"})
        # una raíz cambiada en el código no carga
        from unittest import mock
        with mock.patch.object(tlspin, "PINS", frozenset(list(tlspin.PINS)[1:])):
            with self.assertRaises(tlspin.PinError):
                tlspin.roots()

    def test_the_spki_pin_is_openssls(self):
        from arx import tlspin
        # ISRG Root X1: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
        x1 = [d for d in tlspin.roots() if b"ISRG Root X1" in d][0]
        self.assertEqual(tlspin.spki_pin(x1), "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=")

    def test_the_verified_chain_must_pass_through_a_pinned_key(self):
        from arx import tlspin

        class Sock:
            def __init__(self, chain):
                self.chain = chain

            def get_verified_chain(self):
                return self.chain
        x1 = tlspin.roots()[0]
        self.assertTrue(tlspin.chain_pinned(Sock([b"\x30\x00", x1])))
        self.assertFalse(tlspin.chain_pinned(Sock([b"\x30\x03\x02\x01\x00"])))
        self.assertFalse(tlspin.chain_pinned(Sock([])))

    def test_a_ca_added_to_the_system_store_does_not_bless_a_mitm(self):
        """root añade su CA al almacén del sistema (aquí, SSL_CERT_FILE) y se pone en medio de api.launchpad.net: con
        urllib (lo de antes) la API «de Canonical» contesta lo que él quiera; con tlspin, no hay conexión."""
        import http.server
        import socket
        import ssl
        import tempfile
        import threading
        import urllib.request
        from unittest import mock
        from arx import tlspin
        d = tempfile.mkdtemp(prefix="arx-t5-")
        got = _openssl_ca_and_leaf(d, "api.launchpad.net")
        if got is None:
            self.skipTest("sin openssl")
        ca, leaf, key = got
        body = b'{"entries": [{"lie": true}]}'

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(leaf, key)
        srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        real = socket.create_connection

        def to_mitm(addr, *a, **k):
            return real(("127.0.0.1", port), *a, **k) if addr[0] == "api.launchpad.net" else real(addr, *a, **k)
        url = "https://api.launchpad.net/devel/ubuntu/+archive/primary?ws.op=getPublishedBinaries"
        with mock.patch("socket.create_connection", to_mitm), mock.patch.dict(os.environ, {"no_proxy": "*"}):
            ctx = ssl.create_default_context(cafile=ca)      # lo que vería urllib con la CA de root en el almacén
            with urllib.request.urlopen(url, context=ctx, timeout=10) as r:
                self.assertEqual(r.read(), body)             # el ataque, sin tlspin
            self.assertIsNone(tlspin.get(url, 1 << 20))       # con tlspin: no
            from arx.modules import snapshot
            with mock.patch.object(snapshot, "MIN_GAP_S", 0):
                self.assertIsNone(snapshot._get(url, 1 << 20))   # y snapshot pasa por tlspin

    def test_snapshot_uses_tlspin_only_for_launchpad(self):
        from unittest import mock
        from arx import tlspin
        from arx.modules import snapshot
        calls = []
        with mock.patch.object(tlspin, "get", lambda url, limit, which="launchpad": calls.append(url) or b"{}"), \
                mock.patch.object(snapshot, "MIN_GAP_S", 0), \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("no urllib for Launchpad")):
            self.assertEqual(snapshot._get("https://api.launchpad.net/devel/x", 10), b"{}")
        self.assertEqual(calls, ["https://api.launchpad.net/devel/x"])


class T5_LaunchpadDoesNotWhitewashAChangedManifest(unittest.TestCase):
    """Sellado con un .md5sums (el de un binario con puerta trasera, de antes de Arx) y reescrito después, sin cambiar
    de versión, con el del .deb de Launchpad: que case con Launchpad no hace bueno el cambio (apt no puede reinstalar
    una versión que ningún índice sirve; quien reescribe el .md5sums, sí)."""

    def test_a_changed_manifest_stays_tampered(self):
        import hashlib
        import json
        from unittest import mock
        import test_0112_lim_confianza_revision as rv
        from arx import config
        from arx.modules import aptchain, pkgseal, snapshot

        class B(rv.Base):
            def runTest(self):
                pass
        b = B()
        b.setUp()
        self.addCleanup(b.doCleanups)
        old = "1:9.2p1-1ubuntu0.1"
        deb = rv.make_deb("openssh-server", old, "amd64", rv.SSHD)
        evil = rv.make_deb("openssh-server", old, "amd64", {**rv.SSHD, "usr/sbin/sshd": rv.EVIL})
        lp = {"sha256": hashlib.sha256(deb).hexdigest(), "size": len(deb),
              "url": "https://launchpad.net/ubuntu/+archive/primary/+files/openssh-server_9.2p1-1ubuntu0.1_amd64.deb"}

        def fake_download(urls, filename, sha, size, dest, left=None):
            if urls[0] + "/" + filename != lp["url"] or sha != lp["sha256"]:
                return None
            with open(dest, "wb") as f:
                f.write(deb)
            return dest
        osr = {"ID": "ubuntu", "VERSION_CODENAME": "jammy"}
        patches = [mock.patch.object(pkgseal, "snapshot_enabled", lambda: True),
                   mock.patch.object(snapshot, "os_release", lambda: osr),
                   mock.patch.object(snapshot, "_get", lambda *a, **k: None),
                   mock.patch.object(snapshot, "launchpad_record", lambda *a, **k: lp),
                   mock.patch.object(aptchain, "download", fake_download)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        b.r.install(deb, "openssh-server", old, "amd64")
        pkgseal._mem.update(sig=None, store=None)
        pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(pkgseal.origin("openssh-server"), "launchpad")
        # el sello tenía el manifiesto de otro contenido (el del binario troyano): se simula sellado así
        store = json.loads((config.state_dir() / "pkgseal.json").read_text())
        rec = store["pkgs"]["openssh-server:amd64"]
        with open(os.path.join(b.r.d, "info", "openssh-server.md5sums"), "rb") as f:
            legit = f.read()
        b.r.install(evil, "openssh-server", old, "amd64")
        evil_md5, _p = aptchain.installed_md5sums("openssh-server", "amd64")
        rec.update(md5=pkgseal._digest(evil_md5), lvl="tofu")
        store["root"] = pkgseal.root_of(store)
        pkgseal._save(store)
        pkgseal._remember_seal({"root": store["root"], "prev": None, "anchors": sorted(store["anchors"])}, saved=True)
        # y ahora el .md5sums se reescribe con el de Launchpad, sin cambiar de versión
        with open(os.path.join(b.r.d, "info", "openssh-server.md5sums"), "wb") as f:
            f.write(legit)
        pkgseal._mem.update(sig=None, store=None)
        pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)
        after = json.loads((config.state_dir() / "pkgseal.json").read_text())["pkgs"]["openssh-server:amd64"]
        self.assertEqual((after.get("bad") or {}).get("kind"), "tamper", after)
        self.assertNotEqual(after.get("lvl"), "launchpad")
        kinds = {f["kind"] for f in pkgseal.findings(set())}
        self.assertIn("manifest_tamper", kinds)


class T3_Kd2IsNegotiatedWithTheWitnesses(unittest.TestCase):
    """Un testigo ≤ 0.1.1.1 deriva la llave del registro con la cabeza: si el servidor pasaba a v2 al actualizarse, el
    testigo daba por falsificada cada línea. Ahora el servidor pasa a v2 solo cuando todos sus testigos lo anuncian."""

    def setUp(self):
        from unittest import mock
        from test_0112_lim_confianza_retencion import Compaction
        c = type("C", (Compaction,), {"runTest": lambda s: None})()
        c.setUp()
        self.addCleanup(c.doCleanups)
        self.c = c
        from arx import config
        from arx.modules import witness
        self.config, self.witness = config, witness
        self.url = "https://testigo.test:8445"
        cfg = config.load_config() or {}
        cfg["witness"] = {"targets": [{"url": self.url, "pin": "ab" * 32, "agent": "cd" * 16}]}
        config.save_config(cfg)
        p = mock.patch.object(witness, "kd2_ready", wraps=witness.kd2_ready)
        p.start()
        self.addCleanup(p.stop)

    def _chain_kd2(self):
        from arx.modules import logchain
        rows = self.c.all_rows()
        return [r.get(logchain.FIELD, {}).get("kd2") for r in rows if isinstance(r.get(logchain.FIELD), dict)]

    def test_an_old_witness_keeps_the_old_derivation_and_a_new_one_moves_it(self):
        from test_0112_lim_confianza_retencion import T0
        from arx.modules import logchain
        self.assertFalse(self.witness.kd2_ready())            # emparejado y sin anunciar nada: un testigo de antes
        for i in range(30):
            self.c.add(i, now=T0 + 11 * i)
        self.assertEqual(set(self._chain_kd2()), {None})      # ni una línea en v2
        self.assertFalse(logchain.kd2_in_use())
        # lo que vería el testigo de antes (sin saber de kd2): verifica
        a_rows = self.c.all_rows()
        self.assertTrue(all("kd2" not in (r.get(logchain.FIELD) or {}) for r in a_rows))
        # el testigo se actualiza: lo anuncia en su respuesta, y desde la época siguiente la cadena pasa a v2
        self.witness._update_target(self.url, kd2=True)
        self.assertTrue(self.witness.kd2_ready())
        for i in range(30, 60):
            self.c.add(i, now=T0 + 11 * i)
        got = [k for k in self._chain_kd2() if k is not None]
        self.assertTrue(got)
        self.assertTrue(logchain.kd2_in_use())
        rep = logchain.verify(self.c.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:2])

    def test_without_witnesses_v2_from_the_start(self):
        cfg = self.config.load_config() or {}
        cfg["witness"] = {"targets": []}
        self.config.save_config(cfg)
        self.assertTrue(self.witness.kd2_ready())

    def test_the_witness_announces_it_in_every_answer(self):
        import tempfile
        from arx.modules import witness_server
        self.assertIn("kd2", witness_server.CAPS)
        from pathlib import Path
        w = witness_server.Witness(Path(tempfile.mkdtemp(prefix="arx-t3w-")), quiet=True)
        self.assertIn("kd2", w.beat({"agent": "00" * 16})[1]["caps"])
        self.assertIn("kd2", w.pair({"code": "x"}, "127.0.0.1")[1]["caps"])

    def test_the_beat_answer_sets_what_the_witness_knows(self):
        from unittest import mock
        w = self.witness
        target = {"url": self.url, "pin": "ab" * 32}
        old = {"ok": True, "ack": {"id": None}}
        with mock.patch.object(w, "post", lambda *a, **k: dict(old)):
            w._send(target, b"\x01" * 32, "running", None, 5)
        self.assertIs(w._target_state(self.url).get("kd2"), False)
        with mock.patch.object(w, "post", lambda *a, **k: {**old, "caps": ["kd2"]}):
            w._send(target, b"\x01" * 32, "running", None, 5)
        self.assertIs(w._target_state(self.url).get("kd2"), True)

    def test_pairing_an_old_witness_to_a_v2_chain_warns(self):
        from unittest import mock
        from test_0112_lim_confianza_retencion import T0
        from arx.modules import logchain
        w = self.witness
        cfg = self.config.load_config() or {}
        cfg["witness"] = {"targets": []}
        self.config.save_config(cfg)
        for i in range(5):
            self.c.add(i, now=T0 + 11 * i)
        self.assertTrue(logchain.kd2_in_use())
        pub = w.public_hex(w.secret())
        reply = {"ok": True, "agent": w.agent_id(pub), "witness": "viejo"}
        with mock.patch.object(w, "post", lambda *a, **k: dict(reply)):
            r = w.pair("https://viejo.test:8445", "ef" * 32, "123456")
        self.assertTrue(r["ok"])
        self.assertIn("0.1.2", r.get("warning", ""))
        with mock.patch.object(w, "post", lambda *a, **k: {**reply, "caps": ["kd2"]}):
            r = w.pair("https://nuevo.test:8445", "ef" * 32, "123456")
        self.assertNotIn("warning", r)


if __name__ == "__main__":
    unittest.main()
