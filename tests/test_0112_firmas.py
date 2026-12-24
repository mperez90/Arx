"""0.1.2 · firmas: lo que arx.openpgp admite de una firma RSA y lo que Arx hace en cuanto cambia la versión de kubelet.

- Una v3 (las cabeceras de rpm) solo es binaria (0x00), también para la comprobación matemática sola.
- RSA, con resúmenes de al menos 256 bits; una v3, además, solo con SHA-2.
- RSA con SHA-3 (RFC 9580, tabla 24) se comprueba con su codificación.
- kubelet actualizado: el vigía del guardián lo sella en cuanto dpkg termina, y el gate y el guardián lo vuelven a mirar
  en cuanto cambia el sello, sin esperar a sus cachés.
- Las llaves oficiales fijadas por el SHA-256 de su material (las de Ubuntu Pro) se cargan aunque su autofirma sea SHA-1;
  sus subllaves, solo las fijadas igual; una firma de datos con SHA-1 no vale nunca.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from test_0112_pkgseal_rpm_v3 import D, N, KeyRSA, _mpi, _pkt  # noqa: E402

from arx import archivekeys, openpgp  # noqa: E402

# RFC 9580, tabla 24: el DigestInfo de cada resumen con EMSA-PKCS1-v1_5
INFOS = {"sha224": "302d300d06096086480165030402040500041c", "sha256": "3031300d060960864801650304020105000420",
         "sha384": "3041300d060960864801650304020205000430", "sha512": "3051300d060960864801650304020305000440",
         "sha3_256": "3031300d060960864801650304020805000420",
         "sha3_512": "3051300d060960864801650304020a05000440", "sha1": "3021300906052b0e03021a05000414"}
HALGO = {"sha224": 11, "sha256": 8, "sha384": 9, "sha512": 10, "sha3_256": 12, "sha3_512": 14, "sha1": 2}
WHEN = 1_700_000_000


def _rsa(hname, digest):
    k = (N.bit_length() + 7) // 8
    t = bytes.fromhex(INFOS[hname]) + digest
    return pow(int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t, "big"), D, N)


def v3(key, data, hname="sha256", stype=0x00, created=WHEN):
    digest = hashlib.new(hname, data + bytes([stype]) + struct.pack(">I", created)).digest()
    body = (bytes([3, 5, stype]) + struct.pack(">I", created) + bytes.fromhex(key.fpr[-16:])
            + bytes([1, HALGO[hname]]) + digest[:2] + _mpi(_rsa(hname, digest)))
    return _pkt(2, body)


def v4(key, data, hname="sha256", stype=0x00, created=WHEN, forge=False):
    hashed = bytes([5, 2]) + struct.pack(">I", created) + bytes([22, 33, 4]) + bytes.fromhex(key.fpr)
    head = bytes([4, stype, 1, HALGO[hname]]) + struct.pack(">H", len(hashed)) + hashed
    digest = hashlib.new(hname, data + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
    s = 12345 if forge else _rsa(hname, digest)
    return _pkt(2, head + struct.pack(">H", 0) + digest[:2] + _mpi(s)), head


class _Key(unittest.TestCase):
    def setUp(self):
        self.key = KeyRSA()
        self.certs = openpgp.read_keyring(self.key.keyring())
        self.pub = self.certs[0].key
        self.data = b"\x8e\xad\xe8\x01\x00\x00\x00\x00 la region firmada de una cabecera"

    def ok(self, sig, data=None, v3=False):
        return openpgp.verify_bytes(sig, self.data if data is None else data, self.certs, v3=v3) is not None


class V3IsBinary(_Key):
    """A1: la v3 solo de tipo 0x00, también en _check_math sola (no solo en quien la llama)."""

    def test_a_binary_v3_passes_the_math(self):
        body = next(b for t, b in openpgp.packets(v3(self.key, self.data)) if t == 2)
        self.assertTrue(openpgp._check_math(openpgp.parse_signature(body, v3=True), self.pub, self.data))

    def test_a_v4_read_as_a_v3_does_not(self):
        """La misma matemática que una v4 de verdad (datos ‖ parte resumida ‖ 04, tipo FF, «hora» su longitud)."""
        sig, head = v4(self.key, self.data)
        self.assertTrue(self.ok(sig))
        body = next(b for t, b in openpgp.packets(sig) if t == 2)
        rest = body[len(head) + 2:]
        as_v3 = (bytes([3, 5, 0xFF]) + struct.pack(">I", len(head)) + bytes.fromhex(self.key.fpr[-16:])
                 + bytes([1, 8]) + rest)
        other = self.data + head + b"\x04"
        parsed = openpgp.parse_signature(as_v3, v3=True)
        self.assertFalse(openpgp._check_math(parsed, self.pub, other))
        self.assertFalse(self.ok(_pkt(2, as_v3), other, v3=True))

    def test_other_types_neither(self):
        for stype in (0x01, 0x13, 0x18, 0x1F):
            body = next(b for t, b in openpgp.packets(v3(self.key, self.data, stype=stype)) if t == 2)
            self.assertFalse(openpgp._check_math(openpgp.parse_signature(body, v3=True), self.pub, self.data),
                             hex(stype))


class RsaDigests(_Key):
    """Nota 1: RSA con resúmenes de al menos 256 bits (como las demás); SHA-224 ya no."""

    def test_sha2_of_256_bits_and_more(self):
        for h in ("sha256", "sha384", "sha512"):
            self.assertTrue(self.ok(v4(self.key, self.data, h)[0]), h)
            self.assertTrue(self.ok(v3(self.key, self.data, h), v3=True), h)

    def test_sha224_is_refused_in_v4_and_v3(self):
        self.assertFalse(self.ok(v4(self.key, self.data, "sha224")[0]))
        self.assertFalse(self.ok(v3(self.key, self.data, "sha224"), v3=True))

    def test_a_cleartext_index_with_sha224_neither(self):
        text = "Origin: Prueba\nSuite: stable\n"
        signed = openpgp.canonical_text(text[:-1])   # el último salto es de la armadura
        sig, _h = v4(self.key, signed, "sha224", stype=0x01)
        import base64
        arm = "-----BEGIN PGP SIGNATURE-----\n\n" + base64.b64encode(sig).decode() + "\n-----END PGP SIGNATURE-----\n"
        clear = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA224\n\n" + text + arm).encode()
        self.assertIsNone(openpgp.verify_cleartext(clear, self.certs, now=WHEN + 10))
        sig, _h = v4(self.key, signed, "sha256", stype=0x01)
        arm = "-----BEGIN PGP SIGNATURE-----\n\n" + base64.b64encode(sig).decode() + "\n-----END PGP SIGNATURE-----\n"
        clear = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + text + arm).encode()
        self.assertIsNotNone(openpgp.verify_cleartext(clear, self.certs, now=WHEN + 10))


class V3OnlySha2(_Key):
    """Nota 2: una v3, solo con SHA-2; SHA-3 con RSA vale en v4 (RFC 9580), con su DigestInfo."""

    def test_v3_with_sha3_is_refused(self):
        for h in ("sha3_256", "sha3_512"):
            self.assertFalse(self.ok(v3(self.key, self.data, h), v3=True), h)

    def test_v4_rsa_with_sha3_verifies(self):
        for h in ("sha3_256", "sha3_512"):
            self.assertTrue(self.ok(v4(self.key, self.data, h)[0]), h)

    def test_a_forged_rsa_sha3_signature_is_just_invalid(self):
        """Una firma RSA con SHA-3 que no casa: no vale, sin excepción."""
        for h in ("sha3_256", "sha3_512"):
            self.assertIsNone(openpgp.verify_bytes(v4(self.key, self.data, h, forge=True)[0], self.data, self.certs))

    def test_a_hash_without_its_encoding_is_just_invalid(self):
        """Un resumen de HASHES sin su DigestInfo (uno que se añada mañana): la firma no vale, sin excepción."""
        sig = v4(self.key, self.data, "sha3_256")[0]
        with mock.patch.dict(openpgp._DIGESTINFO):
            del openpgp._DIGESTINFO["sha3_256"]
            self.assertIsNone(openpgp.verify_bytes(sig, self.data, self.certs))

    def test_every_hash_has_its_encoding(self):
        self.assertLessEqual(set(openpgp.HASHES.values()), set(openpgp._DIGESTINFO))
        for name in openpgp.HASHES.values():
            self.assertEqual(openpgp._DIGESTINFO[name].hex(), INFOS[name], name)


def _sub(t, v):
    return bytes([len(v) + 1, t]) + v


class LegacyKey:
    """Una llave RSA de prueba con autofirmas SHA-1 (como las de Ubuntu Pro) y, si se pide, una subllave."""

    def __init__(self, created=1_600_000_000, sub=None, self_hash="sha1"):
        self.created, self.self_hash = created, self_hash
        self.body = b"\x04" + struct.pack(">I", created) + b"\x01" + _mpi(N) + _mpi(openpgp_E())
        self.blob = b"\x99" + struct.pack(">H", len(self.body)) + self.body
        self.fpr = hashlib.sha1(self.blob).hexdigest().upper()
        self.sub = sub   # (creada, capacidades, resumen de la unión, resumen de la firma cruzada)
        if sub:
            self.sub_body = b"\x04" + struct.pack(">I", sub[0]) + b"\x01" + _mpi(N) + _mpi(openpgp_E())
            self.sub_blob = b"\x99" + struct.pack(">H", len(self.sub_body)) + self.sub_body
            self.sub_fpr = hashlib.sha1(self.sub_blob).hexdigest().upper()

    def _sig(self, hname, data, stype, extra=b"", unhashed=b"", fpr=None, created=None):
        hashed = _sub(2, struct.pack(">I", created or self.created + 1)) + \
            _sub(33, b"\x04" + bytes.fromhex(fpr or self.fpr)) + extra
        head = bytes([4, stype, 1, HALGO[hname]]) + struct.pack(">H", len(hashed)) + hashed
        digest = hashlib.new(hname, data + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
        return head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2] + _mpi(_rsa(hname, digest))

    def keyring(self, revoke=False, revoke_hash=None, revoke_sub=None):
        uid = b"Prueba de autofirma SHA-1 <p@test.invalid>"
        out = _pkt(6, self.body)
        if revoke:
            out += _pkt(2, self._sig(revoke_hash or self.self_hash, self.blob, 0x20, _sub(29, b"\x00")))
        out += _pkt(13, uid) + _pkt(2, self._sig(self.self_hash, self.blob + b"\xb4" + struct.pack(">I", len(uid)) + uid,
                                                 0x13, _sub(27, b"\x03")))
        if self.sub:
            created, flags, bind_hash, back_hash = self.sub
            both = self.blob + self.sub_blob
            unhashed = b""
            if back_hash:
                back = self._sig(back_hash, both, 0x19, fpr=self.sub_fpr, created=created + 1)
                unhashed = bytes([255]) + struct.pack(">I", len(back) + 1) + bytes([32]) + back
            out += _pkt(14, self.sub_body) + _pkt(2, self._sig(bind_hash, both, 0x18, _sub(27, bytes([flags])), unhashed,
                                                               created=created + 1))
            if revoke_sub:
                out += _pkt(2, self._sig(revoke_sub, both, 0x28, _sub(29, b"\x00"), created=created + 5))
        return out

    def pin(self, sub=True, wrong=False):
        prim = hashlib.sha256(self.blob).hexdigest().upper()
        if wrong:
            prim = ("0" if prim[0] != "0" else "1") + prim[1:]
        subs = (hashlib.sha256(self.sub_blob).hexdigest().upper(),) if self.sub and sub else ()
        return mock.patch.dict(archivekeys.MATERIAL_SHA256, {self.fpr: (prim, subs)})


def openpgp_E():
    from test_0112_pkgseal_rpm_v3 import E
    return E


class LegacySelfSigned(unittest.TestCase):
    """Una oficial fijada por el SHA-256 de su material se carga aunque su autofirma sea SHA-1; sin ese dato, no."""

    def setUp(self):
        self.data = b"un indice firmado"

    def test_not_pinned_it_does_not_load(self):
        self.assertEqual(openpgp.read_keyring(LegacyKey().keyring()), [])

    def test_pinned_it_loads_and_signs_with_sha2(self):
        k = LegacyKey()
        with k.pin():
            certs = openpgp.read_keyring(k.keyring())
        self.assertEqual([c.fpr for c in certs], [k.fpr])
        self.assertTrue(certs[0].flags & openpgp.FLAG_SIGN)
        self.assertIsNotNone(openpgp.verify_bytes(v4(k, self.data)[0], self.data, certs))

    def test_a_data_signature_with_sha1_never(self):
        k = LegacyKey()
        with k.pin():
            certs = openpgp.read_keyring(k.keyring())
            self.assertIsNone(openpgp.verify_bytes(v4(k, self.data, "sha1")[0], self.data, certs))
            body = next(b for t, b in openpgp.packets(v4(k, self.data, "sha1")[0]) if t == 2)
            self.assertFalse(openpgp._check_math(openpgp.parse_signature(body), certs[0].key, self.data))

    def test_another_material_with_that_fingerprint_does_not(self):
        k = LegacyKey()
        with k.pin(wrong=True):
            self.assertEqual(openpgp.read_keyring(k.keyring()), [])

    def test_a_sha2_self_signature_needs_no_pin(self):
        self.assertEqual(len(openpgp.read_keyring(LegacyKey(self_hash="sha256").keyring())), 1)

    def test_its_sha1_revocation_counts(self):
        k = LegacyKey()
        with k.pin():
            certs = openpgp.read_keyring(k.keyring(revoke=True))
        self.assertEqual(len(certs), 1)
        self.assertIsNotNone(certs[0].revoked_at)
        self.assertIsNone(openpgp.verify_bytes(v4(k, self.data, created=WHEN)[0], self.data, certs))

    def test_a_sha1_revocation_counts_on_any_key(self):
        """rev-firmas (H2): una revocación solo quita confianza: con SHA-1 cuenta también sin fijar nada."""
        k = LegacyKey(self_hash="sha256")
        certs = openpgp.read_keyring(k.keyring(revoke=True, revoke_hash="sha1"))
        self.assertEqual(len(certs), 1)
        self.assertIsNotNone(certs[0].revoked_at)
        self.assertIsNone(openpgp.verify_bytes(v4(k, b"x")[0], b"x", certs))
        k2 = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x0C, "sha256", None))
        subs = openpgp.read_keyring(k2.keyring(revoke_sub="sha1"))[0].subkeys
        self.assertIsNotNone(subs[0].revoked_at)
        self.assertIsNone(openpgp.read_keyring(k2.keyring())[0].subkeys[0].revoked_at)

    def test_a_subkey_counts_only_pinned_too(self):
        k = LegacyKey(sub=(1_600_000_100, 0x0C, "sha1", None))
        with k.pin(sub=True):
            self.assertEqual([s.key.fpr for s in openpgp.read_keyring(k.keyring())[0].subkeys], [k.sub_fpr])
        with k.pin(sub=False):
            self.assertEqual(openpgp.read_keyring(k.keyring())[0].subkeys, [])

    def test_a_signing_subkey_keeps_its_sha1_cross_signature_only_pinned(self):
        k = LegacyKey(sub=(1_600_000_100, 0x02, "sha1", "sha1"))
        with k.pin(sub=True):
            subs = openpgp.read_keyring(k.keyring())[0].subkeys
        self.assertTrue(subs and subs[0].flags & openpgp.FLAG_SIGN)
        k2 = LegacyKey(sub=(1_600_000_100, 0x02, "sha256", "sha1"))   # la unión con SHA-2, la cruzada con SHA-1
        with k2.pin(sub=False):
            subs = openpgp.read_keyring(k2.keyring())[0].subkeys
        self.assertEqual(len(subs), 1)
        self.assertFalse(subs[0].flags & openpgp.FLAG_SIGN, "sin fijar, su firma cruzada SHA-1 no vale")
        with k2.pin(sub=True):
            subs = openpgp.read_keyring(k2.keyring())[0].subkeys
        self.assertTrue(subs[0].flags & openpgp.FLAG_SIGN)


VEC = os.path.join(os.path.dirname(__file__), "vectors", "ubuntu-pro")


class UbuntuPro(unittest.TestCase):
    """Las llaves de Ubuntu Pro (ubuntu-pro-client: autofirmas SHA-1) se cargan con sus SHA-256 de archivekeys, y los
    InRelease de ESM que firman se verifican."""

    def keys(self, name):
        with open(os.path.join(VEC, name), "rb") as f:
            return openpgp.read_keyring(f.read())

    def test_every_pro_key_loads(self):
        names = sorted(n for n in os.listdir(VEC) if n.endswith(".gpg"))
        self.assertEqual(len(names), 9)
        seen = set()
        for n in names:
            certs = self.keys(n)
            self.assertEqual(len(certs), 1, n)
            self.assertIn(certs[0].fpr, archivekeys.OFFICIAL["ubuntu"], n)
            self.assertTrue(certs[0].flags & openpgp.FLAG_SIGN, n)
            pin = archivekeys.MATERIAL_SHA256[certs[0].fpr]
            self.assertEqual(sorted(openpgp.material_sha256(s.key) for s in certs[0].subkeys), sorted(pin[1]), n)
            seen.add(certs[0].fpr)
        self.assertEqual(seen, set(archivekeys.MATERIAL_SHA256))

    def test_without_its_pin_it_does_not(self):
        with mock.patch.dict(archivekeys.MATERIAL_SHA256, clear=True):
            self.assertEqual(self.keys("ubuntu-pro-esm-apps.gpg"), [])

    def test_esm_indexes_verify(self):
        certs = [c for n in sorted(os.listdir(VEC)) if n.endswith(".gpg") for c in self.keys(n)]
        for name, signer in (("esm-apps-noble-apps-security.InRelease", "E8A443CE358113D187BEE0E6AB01A101DB53907B"),
                             ("esm-infra-noble-infra-security.InRelease", "56F7650A24C9E9ECF87C4D8D4067E40313CB4B13"),
                             ("realtime-noble.InRelease", "08FE5643EC69FE8117B13990F6D1E58F4DCD9F91")):
            with open(os.path.join(VEC, name), "rb") as f:
                raw = f.read()
            got = openpgp.verify_cleartext(raw, certs, now=1_798_100_000)
            self.assertIsNotNone(got, name)
            self.assertEqual(got[1].primary, signer)
            self.assertIsNone(openpgp.verify_cleartext(raw.replace(b"Components: main", b"Components: mainx"), certs,
                                                       now=1_798_100_000), name)


class _SyncThread:
    def __init__(self, target=None, name=None, daemon=None, args=(), kwargs=None):
        self.target, self.args, self.kwargs = target, args, kwargs or {}

    def start(self):
        self.target(*self.args, **self.kwargs)

    def is_alive(self):
        return False


class KubeletUpgrade(unittest.TestCase):
    """La versión nueva de kubelet cuenta en cuanto pkgseal la verifica: el vigía del guardián la sella al terminar
    dpkg y las cachés del gate y del guardián se rehacen con el sello nuevo."""

    def setUp(self):
        from arx.modules import vitals
        self.d = tempfile.mkdtemp(prefix="arx-firmas-")
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                           "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.path.join(self.d, "s"))
        vitals.reset()
        self.addCleanup(vitals.reset)
        from arx.modules import pkgseal
        self.seal = str(pkgseal._path())
        self.write_seal(1)

    def write_seal(self, n):
        with open(self.seal, "w") as f:
            f.write("{}")
        os.utime(self.seal, ns=(n * 10**9, n * 10**9))

    def world(self):
        """Un kubelet de root con el driver cgroupfs, su paquete instalado en `w.ver` y el sello en `w.sealed`."""
        import types
        from arx.modules import pkgseal, vitals
        w = types.SimpleNamespace(ver="1.34.0", sealed="1.34.0")
        exe = os.path.join(self.d, "kubelet")
        with open(exe, "wb") as f:
            f.write(b"kubelet")
        info = os.path.join(self.d, "info")
        os.makedirs(info, exist_ok=True)
        with open(os.path.join(info, "kubelet.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'kubelet').hexdigest()}  {exe.lstrip('/')}\n")
        status = os.path.join(self.d, "status")
        open(status, "w").close()
        proc = os.path.join(self.d, "proc", "4242")
        os.makedirs(proc)
        for name, text in (("comm", "kubelet\n"), ("cmdline", f"{exe}\0--cgroup-driver=cgroupfs\0"),
                           ("status", "Name:\tkubelet\nUid:\t0\t0\t0\t0\n"),
                           ("cgroup", "0::/system.slice/kubelet.service\n")):
            with open(os.path.join(proc, name), "w") as f:
                f.write(text)
        os.symlink(exe, os.path.join(proc, "exe"))
        for p in (mock.patch.object(vitals, "_root_only", lambda path: True),
                  mock.patch.object(vitals, "DPKG_STATUS", status), mock.patch.object(vitals, "DPKG_INFO", info),
                  mock.patch.object(pkgseal, "origin", lambda pkg: "signed" if w.ver == w.sealed else None),
                  mock.patch.object(pkgseal, "manifest_ok", lambda pkg, path=None: w.ver == w.sealed)):
            p.start()
            self.addCleanup(p.stop)
        return w, os.path.join(self.d, "proc")

    def test_the_gate_looks_again_when_the_seal_changes(self):
        from arx.modules import vitals
        w, proc = self.world()
        self.assertEqual(vitals.slice_writer(proc=proc, now=0.0, mode="auto"), "kubelet (cgroupfs)")
        w.ver = "1.34.1"          # dpkg: la versión nueva, sin verificar todavía
        vitals._kubelet_pkg.update(sig=None)
        self.assertIsNone(vitals.slice_writer(proc=proc, now=vitals.SLICE_WRITER_S + 1, mode="auto"))
        w.sealed = "1.34.1"       # pkgseal la verifica y reescribe el sello
        self.write_seal(2)
        self.assertEqual(vitals.slice_writer(proc=proc, now=vitals.SLICE_WRITER_S + 2, mode="auto"),
                         "kubelet (cgroupfs)", "sin esperar a SLICE_WRITER_S")
        shutil.rmtree(proc)       # con el mismo sello, la caché sigue valiendo (no se recorre /proc cada vez)
        self.assertEqual(vitals.slice_writer(proc=proc, now=vitals.SLICE_WRITER_S + 3, mode="auto"),
                         "kubelet (cgroupfs)")

    def test_the_guard_asks_again_until_the_gate_says_it_with_this_seal(self):
        from arx.modules import selfprotect, vitals
        asked, answer = [], {"ok": True, "slice_writer": None, "slice_seal": 1 * 10**9}

        def ask(req, **_k):
            asked.append(req["op"])
            return dict(answer)
        with mock.patch.object(selfprotect, "ask_gate", ask):
            self.assertIsNone(vitals.effective_slice_writer(now=0.0))
            self.assertIsNone(vitals.effective_slice_writer(now=1.0))
            self.assertEqual(len(asked), 1, "con el mismo sello, de la caché")
            self.write_seal(2)
            self.assertIsNone(vitals.effective_slice_writer(now=2.0))
            self.assertIsNone(vitals.effective_slice_writer(now=3.0))
            self.assertEqual(len(asked), 3, "el gate aún habla del sello de antes: se le vuelve a preguntar")
            answer.update(slice_writer="kubelet (cgroupfs)", slice_seal=2 * 10**9)
            self.assertEqual(vitals.effective_slice_writer(now=4.0), "kubelet (cgroupfs)")
            self.assertEqual(vitals.effective_slice_writer(now=5.0), "kubelet (cgroupfs)")
            self.assertEqual(len(asked), 4)
            vitals.reset()
            answer.pop("slice_seal")   # un gate de antes: como siempre, SLICE_GATE_S
            vitals.effective_slice_writer(now=6.0)
            self.write_seal(3)
            vitals.effective_slice_writer(now=7.0)
            self.assertEqual(len(asked), 5)

    def test_the_gate_says_the_seal_it_looked_with(self):
        from arx.modules import selfprotect
        with open(selfprotect.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"slice_seal": getattr(self, "slice_seal", None)', src)
        self.assertIn('self.slice_seal = vitals._slice_writer.get("seal") if _cgfiles_mode[0] == "auto" else None',
                      src)

    def watch(self, marks, steps, tpm=False, owners=None, gen=None):
        from arx.modules import pkgdb, provenance, selfprotect, tpmusers
        stop, rounds, calls = threading.Event(), [0], []
        self.looked = []
        gen = gen if gen is not None else ["g"]

        def sleep(_s):
            rounds[0] += 1
            if rounds[0] in steps:
                steps[rounds[0]]()
            if rounds[0] >= 8:
                stop.set()

        def no(*_a, **_k):
            raise AssertionError("sin TPM, nada del TPM")
        with mock.patch.object(provenance, "_pkg_mark", lambda pkg: self.looked.append(pkg) or marks.get(pkg)), \
                mock.patch.object(pkgdb, "generation", lambda: gen[0]), \
                mock.patch.object(tpmusers, "owner_pkgs", owners or no), \
                mock.patch.object(tpmusers, "exe_stats", (lambda: {}) if tpm else no), \
                mock.patch.object(selfprotect, "_sock_print", (lambda: None) if tpm else no), \
                mock.patch.object(selfprotect, "guardian_tpm_tell",
                                  (lambda: calls.append("tell") or {"ok": True}) if tpm else no), \
                mock.patch.object(selfprotect, "guardian_tpm_seal",
                                  lambda **k: calls.append(("seal", k.get("tell", True)))), \
                mock.patch.object(selfprotect.threading, "Thread", _SyncThread), \
                mock.patch.object(selfprotect, "TPM_SETTLE_S", 0.0):
            selfprotect.guardian_tpm_watch(stop, sleep=lambda s: sleep(s), tpm=tpm)
        return calls

    def test_the_watch_seals_a_new_kubelet_without_tpm(self):
        marks, gen = {"kubelet": ["kubelet", 1, 1, 1]}, ["g1"]

        def dpkg():
            marks["kubelet"] = ["kubelet", 2, 2, 2]
            gen[0] = "g2"   # dpkg cambió su base
        self.assertEqual(self.watch(marks, {3: dpkg}, gen=gen), [("seal", False)])
        self.assertEqual(self.looked, ["kubelet", "kubelet"], "al empezar y al cambiar la base, no cada segundo")

    def test_kubelet_is_looked_at_when_dpkg_changes_its_base(self):
        marks = {"kubelet": ["kubelet", 1, 1, 1]}

        def touched():
            marks["kubelet"] = ["kubelet", 2, 2, 2]   # sin que cambie la base de dpkg: no se mira
        self.assertEqual(self.watch(marks, {3: touched}), [])

    def test_without_kubelet_nothing_is_watched(self):
        marks = {"kubelet": None}

        def other():
            marks["openssh-server"] = ["openssh-server", 2, 2, 2]
        self.assertEqual(self.watch(marks, {3: other}), [])
        self.assertEqual(self.looked, ["kubelet"], "sin kubelet, se mira al recalcular, no cada segundo")

    def test_the_first_install_of_kubelet(self):
        """rev-firmas2: kubelet que se instala (no estaba): su primera versión, sellada en cuanto dpkg termina."""
        marks, gen = {"kubelet": None}, ["g1"]

        def installed():
            marks["kubelet"] = ["kubelet", 1, 1, 1]
            gen[0] = "g2"
        self.assertEqual(self.watch(marks, {3: installed}, gen=gen), [("seal", False)])
        self.assertEqual(self.looked, ["kubelet", "kubelet"])

    def test_with_tpm_kubelet_too(self):
        marks = {"systemd": ["systemd", 1, 1, 1], "kubelet": ["kubelet", 1, 1, 1]}

        def dpkg():
            marks["kubelet"] = ["kubelet", 2, 2, 2]
        gen = ["g1"]

        def dpkg2():
            dpkg()
            gen[0] = "g2"
        calls = self.watch(marks, {3: dpkg2}, tpm=True, owners=lambda: ["systemd"], gen=gen)
        self.assertIn(("seal", True), calls)

    def test_the_seal_without_tpm_says_nothing_to_the_gate(self):
        from arx.modules import pkgseal, selfprotect
        sealed = []
        with mock.patch.object(pkgseal, "dpkg_busy", lambda: None), \
                mock.patch.object(pkgseal, "update_safely", lambda wait=0.0: sealed.append(wait)), \
                mock.patch.object(selfprotect, "guardian_tpm_tell", side_effect=AssertionError("al gate")):
            self.assertIsNone(selfprotect.guardian_tpm_seal(sleep=lambda s: None, tell=False))
        self.assertEqual(sealed, [selfprotect.TPM_SEAL_WAIT_S])

    def test_which_watch_the_guardian_starts(self):
        from arx.modules import pkgdb, selfprotect, tpmusers
        for tpm, backend, want in ((True, "rpm", "tpm"), (True, "dpkg", "tpm"), (False, "dpkg", "pkgs"),
                                   (False, "rpm", None)):
            with mock.patch.object(selfprotect.os.path, "exists", lambda p, t=tpm: t and p in tpmusers.DEVICES), \
                    mock.patch.object(pkgdb, "backend", lambda b=backend: b):
                self.assertEqual(selfprotect.pkg_watch_mode(), want, (tpm, backend))
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertIn('_spawn(lambda: _sp.guardian_tpm_watch(tpm=_watch == "tpm"), "arx-tpm-watch")', src)


if __name__ == "__main__":
    unittest.main()
