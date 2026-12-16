"""0.1.2 · pista «cuentas» · 01-H1: las firmas que sirven de segundo factor con el secreto FUERA del servidor.

`arx.p256` (ECDSA P-256) y `arx.sshsig` (el formato SSHSIG de `ssh-keygen -Y sign`), en Python puro. Los vectores de
tests/vectors/sshsig.json son firmas reales hechas con OpenSSH 10.3 (`ssh-keygen -Y sign -n arx`) con llaves de usar y
tirar (ahí solo están las mitades públicas y las firmas); las de llaves FIDO2 («sk-») son sintéticas con el formato de
PROTOCOL.u2f, y `ssh-keygen -Y verify` las da por buenas (así se comprobó que el formato es el de OpenSSH).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import ed25519, p256, sshsig  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "vectors", "sshsig.json"), encoding="utf-8") as _f:
    VEC = json.load(_f)
MSG = VEC["message"].encode()

# RFC 6979, apéndice A.2.5 (P-256, SHA-256)
UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
RFC_POINT = b"\x04" + UX.to_bytes(32, "big") + UY.to_bytes(32, "big")
RFC = ((b"sample", 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
       (b"test", 0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
        0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083))


def blob_of(pub_line: str) -> str:
    return sshsig.parse_public(pub_line)["blob"]


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def rearmor(raw: bytes) -> str:
    b64 = base64.b64encode(raw).decode()
    return "\n".join([sshsig.BEGIN, *(b64[i:i + 70] for i in range(0, len(b64), 70)), sshsig.END])


class P256(unittest.TestCase):
    def test_rfc6979_vectors(self):
        for message, r, s in RFC:
            self.assertTrue(p256.verify(RFC_POINT, message, r, s), message)

    def test_a_signature_made_by_openssl(self):
        v = VEC["p256_der"]
        rs = p256.parse_der(bytes.fromhex(v["der"]))
        self.assertIsNotNone(rs)
        self.assertTrue(p256.verify(bytes.fromhex(v["point"]), v["message"].encode(), *rs))
        self.assertFalse(p256.verify(bytes.fromhex(v["point"]), v["message"].encode() + b"!", *rs))

    def test_anything_changed_is_refused(self):
        message, r, s = RFC[0]
        self.assertFalse(p256.verify(RFC_POINT, b"sampl3", r, s))
        self.assertFalse(p256.verify(RFC_POINT, message, r ^ 1, s))
        self.assertFalse(p256.verify(RFC_POINT, message, r, s ^ 1))
        self.assertFalse(p256.verify(RFC_POINT, message, s, r))

    def test_r_and_s_out_of_range(self):
        """Los casos de Wycheproof para un verificador: 0, n, n + r, negativos."""
        message, r, s = RFC[0]
        for bad_r, bad_s in ((0, s), (r, 0), (p256.N, s), (r, p256.N), (r + p256.N, s), (r, s + p256.N), (-r, s),
                             (r, -s), (0, 0), (1, 0)):
            self.assertFalse(p256.verify(RFC_POINT, message, bad_r, bad_s), (bad_r, bad_s))

    def test_the_twin_signature_is_a_signature_too(self):
        """(r, n - s) también verifica: es ECDSA, no un fallo. Por eso un desafío vale UNA vez."""
        message, r, s = RFC[0]
        self.assertTrue(p256.verify(RFC_POINT, message, r, p256.N - s))

    def test_points_that_are_not_on_the_curve(self):
        message, r, s = RFC[0]
        off = b"\x04" + UX.to_bytes(32, "big") + (UY ^ 1).to_bytes(32, "big")
        zero = b"\x04" + bytes(64)
        big = b"\x04" + p256.P.to_bytes(32, "big") + UY.to_bytes(32, "big")
        compressed = b"\x03" + UX.to_bytes(32, "big")
        for bad in (off, zero, big, compressed, RFC_POINT[:64], RFC_POINT + b"\0", b"", "texto", None):
            self.assertIsNone(p256.decode_point(bad), repr(bad)[:30])
            self.assertFalse(p256.verify(bad, message, r, s))

    def test_the_generator_and_its_double(self):
        g = (p256.GX, p256.GY, 1)
        self.assertTrue(p256.on_curve(p256.GX, p256.GY))
        d = p256._double(g)
        zinv = pow(d[2], -1, p256.P)
        self.assertEqual(d[0] * zinv * zinv % p256.P,
                         0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978)   # 2·G (SEC 2)
        self.assertEqual(p256._add(g, g)[0] * pow(p256._add(g, g)[2], -2, p256.P) % p256.P,
                         0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978)
        self.assertEqual(p256._add(g, (p256.GX, p256.P - p256.GY, 1))[2], 0, "G + (-G) es el infinito")

    def test_der_is_strict(self):
        good = bytes.fromhex(VEC["p256_der"]["der"])
        r, s = p256.parse_der(good)
        self.assertTrue(0 < r < p256.N and 0 < s < p256.N)
        body = good[2:]
        cases = [good + b"\0",                                    # un byte de sobra
                 good[:-1],                                       # cortada
                 b"\x31" + good[1:],                              # no es una SEQUENCE
                 bytes([0x30, 0x81, len(body)]) + body,           # longitud en forma larga
                 b"", b"\x30\x00", None, "30…"]
        # un cero de relleno de más delante de r
        rb = r.to_bytes(32, "big").lstrip(b"\0")
        rb = (b"\0" + rb) if rb[0] & 0x80 else rb
        sb = s.to_bytes(32, "big").lstrip(b"\0")
        sb = (b"\0" + sb) if sb[0] & 0x80 else sb
        padded = b"\x02" + bytes([len(rb) + 1]) + b"\0" + rb + b"\x02" + bytes([len(sb)]) + sb
        cases.append(b"\x30" + bytes([len(padded)]) + padded)
        # r negativo (sin el cero delante cuando el bit alto está puesto)
        neg = b"\x02\x20" + b"\xff" * 32 + b"\x02" + bytes([len(sb)]) + sb
        cases.append(b"\x30" + bytes([len(neg)]) + neg)
        for bad in cases:
            self.assertIsNone(p256.parse_der(bad), repr(bad)[:40])


class SshSignatures(unittest.TestCase):
    def test_real_openssh_signatures_verify(self):
        for name in ("ed25519", "ecdsa"):
            for alg in ("sha512", "sha256"):
                ok, why, info = sshsig.verify(VEC[name][alg], MSG, blob_of(VEC[name]["pub"]))
                self.assertTrue(ok, f"{name} {alg}: {why}")
                self.assertFalse(info["hardware"])

    def test_another_message_or_another_key_is_refused(self):
        for name, other in (("ed25519", "ecdsa"), ("ecdsa", "ed25519")):
            sig = VEC[name]["sha512"]
            self.assertEqual(sshsig.verify(sig, MSG + b"x", blob_of(VEC[name]["pub"]))[:2], (False, "signature"))
            self.assertEqual(sshsig.verify(sig, MSG, blob_of(VEC[other]["pub"]))[:2], (False, "other key"))

    def test_a_signature_made_for_git_does_not_open_arx(self):
        for name in ("ed25519", "ecdsa"):
            self.assertEqual(sshsig.verify(VEC[name]["other_namespace"], MSG, blob_of(VEC[name]["pub"]))[:2],
                             (False, "namespace"))
            self.assertTrue(sshsig.verify(VEC[name]["other_namespace"], MSG, blob_of(VEC[name]["pub"]), "git")[0])

    def test_a_trailing_newline_from_echo_is_tolerated_and_nothing_else(self):
        for name in ("ed25519", "ecdsa"):
            sig, key = VEC[name]["with_newline"], blob_of(VEC[name]["pub"])
            self.assertFalse(sshsig.verify(sig, MSG, key)[0])
            self.assertTrue(sshsig.verify_any(sig, (MSG, MSG + b"\n", MSG + b"\r\n"), key)[0])
            self.assertFalse(sshsig.verify_any(sig, (MSG, MSG + b" \n"), key)[0])

    def test_hardware_keys_need_the_touch_and_the_pin_when_asked(self):
        for name in ("sk_ed25519", "sk_ecdsa"):
            key = blob_of(VEC[name]["pub"])
            ok, why, info = sshsig.verify(VEC[name]["up"], MSG, key)
            self.assertTrue(ok, why)
            self.assertTrue(info["hardware"] and info["flags"] & sshsig.FLAG_UP and info["counter"] > 0)
            self.assertEqual(sshsig.verify(VEC[name]["up"], MSG, key, need_uv=True)[:2], (False, "no pin"))
            self.assertTrue(sshsig.verify(VEC[name]["up_uv"], MSG, key, need_uv=True)[0])
        self.assertEqual(sshsig.verify(VEC["sk_ed25519"]["no_touch"], MSG, blob_of(VEC["sk_ed25519"]["pub"]))[:2],
                         (False, "no touch"), "una firma sin presencia (no-touch-required) no vale aquí")

    def test_the_flags_are_inside_what_is_signed(self):
        """Poner a mano el bit de PIN en una firma que no lo tenía la invalida: no se puede «subir» una firma."""
        key = blob_of(VEC["sk_ed25519"]["pub"])
        raw = bytearray(sshsig.dearmor(VEC["sk_ed25519"]["up"]))
        i = len(raw) - 5                     # byte de flags: antes del contador de 4 bytes, al final del blob
        self.assertEqual(raw[i], sshsig.FLAG_UP)
        raw[i] |= sshsig.FLAG_UV
        self.assertEqual(sshsig.verify(rearmor(bytes(raw)), MSG, key, need_uv=True)[:2], (False, "signature"))

    def test_garbage_never_raises(self):
        key = blob_of(VEC["ed25519"]["pub"])
        good = sshsig.dearmor(VEC["ed25519"]["sha512"])
        bads = ["", "hola", sshsig.BEGIN, sshsig.BEGIN + "\nAAAA\n" + sshsig.END, None, 7, b"\xff\xfe",
                rearmor(good[:-1]), rearmor(good + b"\0"), rearmor(good[:40]), rearmor(b"SSHSIG"),
                rearmor(b"SSHSIG" + struct.pack(">I", 2) + good[10:]),                 # otra versión
                rearmor(b"SSHSIG" + struct.pack(">I", 1) + struct.pack(">I", 0xFFFFFFF0)),   # una longitud absurda
                "A" * (sshsig.MAX_ARMORED + 1)]
        for bad in bads:
            ok, why, _info = sshsig.verify(bad, MSG, key)
            self.assertFalse(ok, repr(bad)[:40])
            self.assertTrue(why)
        self.assertFalse(sshsig.verify(VEC["ed25519"]["sha512"], MSG, "no es base64 !!")[0])
        self.assertFalse(sshsig.verify(VEC["ed25519"]["sha512"], MSG, base64.b64encode(b"corta").decode())[0])

    def test_an_unknown_hash_or_algorithm_is_refused(self):
        key_line = VEC["ed25519"]["pub"]
        key_blob = base64.b64decode(blob_of(key_line))
        r = sshsig._Reader(sshsig.dearmor(VEC["ed25519"]["sha512"]))
        r.take(10)
        r.string(), r.string(), r.string(), r.string()
        sig_blob = r.string()
        md5 = (sshsig.MAGIC + struct.pack(">I", 1) + _s(key_blob) + _s(b"arx") + _s(b"") + _s(b"md5") + _s(sig_blob))
        self.assertEqual(sshsig.verify(rearmor(md5), MSG, blob_of(key_line))[:2], (False, "hash"))
        # la firma dice ser de otro algoritmo que la llave
        q = sshsig._Reader(sig_blob)
        q.string()
        confused = _s(b"ecdsa-sha2-nistp256") + _s(q.string())
        blob = (sshsig.MAGIC + struct.pack(">I", 1) + _s(key_blob) + _s(b"arx") + _s(b"") + _s(b"sha512") + _s(confused))
        self.assertEqual(sshsig.verify(rearmor(blob), MSG, blob_of(key_line))[:2], (False, "algorithm"))

    def test_only_the_bare_base64_also_works(self):
        raw = sshsig.dearmor(VEC["ed25519"]["sha512"])
        self.assertTrue(sshsig.verify(base64.b64encode(raw).decode(), MSG, blob_of(VEC["ed25519"]["pub"]))[0])
        noisy = "pega aquí:\r\n" + VEC["ed25519"]["sha512"].replace("\n", "\r\n") + "\r\n$ "
        self.assertTrue(sshsig.verify(noisy, MSG, blob_of(VEC["ed25519"]["pub"]))[0])


class PublicKeys(unittest.TestCase):
    def test_the_four_kinds(self):
        for name, typ, hw in (("ed25519", "ssh-ed25519", False), ("ecdsa", "ecdsa-sha2-nistp256", False),
                              ("sk_ed25519", "sk-ssh-ed25519@openssh.com", True),
                              ("sk_ecdsa", "sk-ecdsa-sha2-nistp256@openssh.com", True)):
            k = sshsig.parse_public(VEC[name]["pub"])
            self.assertEqual((k["type"], k["hardware"]), (typ, hw))
            self.assertTrue(k["fp"].startswith("SHA256:"))
            self.assertTrue(k["comment"].startswith("arx-test"))

    def test_what_is_not_accepted(self):
        ed = VEC["ed25519"]["pub"].split()
        rsa = "ssh-rsa " + base64.b64encode(_s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(b"\x00" + b"\xff" * 384)).decode()
        low_order = "ssh-ed25519 " + base64.b64encode(_s(b"ssh-ed25519") + _s(bytes(32))).decode()
        off_curve = "ecdsa-sha2-nistp256 " + base64.b64encode(
            _s(b"ecdsa-sha2-nistp256") + _s(b"nistp256") + _s(b"\x04" + bytes(64))).decode()
        p384 = "ecdsa-sha2-nistp256 " + base64.b64encode(
            _s(b"ecdsa-sha2-nistp256") + _s(b"nistp384") + _s(RFC_POINT)).decode()
        trailing = "ssh-ed25519 " + base64.b64encode(base64.b64decode(ed[1]) + b"\0").decode()
        for bad in ("", "ssh-ed25519", rsa, low_order, off_curve, p384, trailing, "ssh-ed25519 no-es-base64!",
                    "ecdsa-sha2-nistp256 " + ed[1],                       # el tipo de fuera no es el de dentro
                    "ssh-dss AAAA", None):
            with self.assertRaises(ValueError, msg=repr(bad)[:50]):
                sshsig.parse_public(bad)

    def test_the_fingerprint_is_the_one_ssh_keygen_shows(self):
        blob = base64.b64decode(VEC["ed25519"]["pub"].split()[1])
        self.assertEqual(sshsig.fingerprint(blob),
                         "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="))


class Agent(unittest.TestCase):
    """Un agente SSH de mentira en un socket Unix: contesta la lista de llaves y firma con una llave ed25519."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="arx-ag-", dir="/tmp")   # corto: sun_path tiene ~104 bytes
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "agent.sock")
        self.secret = hashlib.sha256(b"arx test agent key, not a secret").digest()
        self.key_blob = _s(b"ssh-ed25519") + _s(ed25519.public_key(self.secret))
        self.asked = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(4)
        self.addCleanup(self.srv.close)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                head = c.recv(4)
                body = c.recv(struct.unpack(">I", head)[0])
                self.asked.append(body[0])
                if body[0] == sshsig.AGENT_IDENTITIES:
                    out = bytes([sshsig.AGENT_IDENTITIES_ANSWER]) + struct.pack(">I", 1) + self.key_blob + _s(b"test")
                    out = bytes([sshsig.AGENT_IDENTITIES_ANSWER]) + struct.pack(">I", 1) + _s(self.key_blob) + _s(b"test")
                elif body[0] == sshsig.AGENT_SIGN:
                    r = sshsig._Reader(body[1:])
                    blob, data = r.string(), r.string()
                    if blob != self.key_blob:
                        out = bytes([5])                                     # SSH_AGENT_FAILURE
                    else:
                        out = bytes([sshsig.AGENT_SIGN_RESPONSE]) + _s(_s(b"ssh-ed25519") +
                                                                        _s(ed25519.sign(self.secret, data)))
                else:
                    out = bytes([5])
                c.sendall(struct.pack(">I", len(out)) + out)

    def test_the_agent_signs_and_the_signature_is_a_normal_sshsig(self):
        self.assertEqual(sshsig.agent_keys(self.path), [self.key_blob])
        sig = sshsig.agent_sign(self.path, self.key_blob, MSG)
        self.assertIsNotNone(sig)
        self.assertTrue(sshsig.verify(sig, MSG, base64.b64encode(self.key_blob).decode())[0])

    def test_a_key_the_agent_does_not_hold_or_no_agent_at_all(self):
        other = _s(b"ssh-ed25519") + _s(ed25519.public_key(hashlib.sha256(b"otra").digest()))
        self.assertIsNone(sshsig.agent_sign(self.path, other, MSG))
        self.assertIsNone(sshsig.agent_sign(os.path.join(self.tmp, "no-existe.sock"), self.key_blob, MSG))
        self.assertEqual(sshsig.agent_keys(os.path.join(self.tmp, "no-existe.sock")), [])


if __name__ == "__main__":
    unittest.main()
