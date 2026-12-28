"""Un TPM 2.0 de mentira para las pruebas de tpmseal (tercera revisión de L3, T6): lo justo para sellar y abrir como
lo hace Arx, con la criptografía del lado del TPM hecha de verdad (sal ECDH P-256 + KDFe, llave de sesión con KDFa,
HMAC de comandos y respuestas, cifrado XOR de parámetros, política PolicyPCR). Lo de verdad se probó contra swtpm
(libtpms) en una VM; esto deja la regresión en CI y deja ver lo que cruza «el bus» (`wire`)."""
from __future__ import annotations

import hashlib
import hmac
import os
import struct

from arx import p256, tpmseal as T

RC_AUTH_FAIL_S1 = 0x98E
RC_POLICY_FAIL_S1 = 0x99D
RC_INTEGRITY = 0x15F
RC_HANDLE = 0x18B


def _take2(buf, off):
    n = struct.unpack(">H", buf[off:off + 2])[0]
    return buf[off + 2:off + 2 + n], off + 2 + n


def _affine(j):
    x, y, z = j
    zi = pow(z, -1, p256.P)
    return x * zi * zi % p256.P, y * zi * zi * zi % p256.P


class FakeTPM2:
    HANDLES_IN = {T.CC_CREATE_PRIMARY: 1, T.CC_CREATE: 1, T.CC_LOAD: 1, T.CC_UNSEAL: 1, T.CC_FLUSH: 0,
                  T.CC_START_AUTH: 2, T.CC_POLICY_PCR: 1, T.CC_PCR_READ: 0, T.CC_READ_CLOCK: 0, 0x182: 1, T.CC_POLICY_AUTH_VALUE: 1}

    def __init__(self, seed: bytes | None = None):
        self.seed = seed or os.urandom(32)
        self.d = int.from_bytes(hmac.new(self.seed, b"srk", hashlib.sha256).digest(), "big") % (p256.N - 1) + 1
        self.q = _affine(p256._mul2(self.d, 0, (p256.GX, p256.GY, 1)))
        self.pcr = {T.TPM_ALG_SHA256: [b"\0" * 32] * 24}
        self.objects: dict[int, dict] = {}
        self.sessions: dict[int, dict] = {}
        self.n = 0
        self.wire: list[bytes] = []          # todo lo que cruza, en los dos sentidos
        self.tamper_unseal = False

    def _new(self, base: int) -> int:
        self.n += 1
        return base + self.n

    def _name(self, h: int) -> bytes:
        o = self.objects.get(h)
        return T.name_of(o["pub"]) if o else struct.pack(">I", h)

    def raw(self, cmd: bytes) -> bytes:
        self.wire.append(cmd)
        try:
            out = self._run(cmd)
        except _Rc as e:
            out = struct.pack(">HII", T.TPM_ST_NO_SESSIONS, 10, e.rc)
        self.wire.append(out)
        return out

    def _run(self, cmd: bytes) -> bytes:
        tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        nh = self.HANDLES_IN[cc]
        handles = [struct.unpack(">I", cmd[10 + 4 * i:14 + 4 * i])[0] for i in range(nh)]
        off = 10 + 4 * nh
        sess = None
        if tag == T.TPM_ST_SESSIONS:
            asz = struct.unpack(">I", cmd[off:off + 4])[0]
            area = cmd[off + 4:off + 4 + asz]
            params = cmd[off + 4 + asz:]
            sh = struct.unpack(">I", area[:4])[0]
            nonce_c, o = _take2(area, 4)
            attrs = area[o]
            mac, _ = _take2(area, o + 1)
            if sh == T.TPM_RS_PW:
                if mac:
                    raise _Rc(RC_AUTH_FAIL_S1)
            else:
                s = self.sessions.get(sh)
                if s is None:
                    raise _Rc(RC_HANDLE)
                # sesión HMAC: sessionKey ‖ authValue de la entidad; de política, solo tras PolicyAuthValue
                ent = (self.objects.get(handles[0]) or {}).get("auth", b"") if handles else b""
                key = s["key"] + (ent if (not s["is_policy"] or s.get("auth_needed")) else b"")
                cp = hashlib.sha256(struct.pack(">I", cc) + b"".join(self._name(h) for h in handles) + params).digest()
                want = hmac.new(key, cp + nonce_c + s["nonce"] + bytes([attrs]), hashlib.sha256).digest()
                if not hmac.compare_digest(mac, want):
                    raise _Rc(RC_AUTH_FAIL_S1)
                if attrs & T.ATTR_DECRYPT:
                    body, rest = _take2(params, 0)
                    mask = T.kdfa(key, b"XOR", nonce_c, s["nonce"], len(body) * 8)
                    params = T._b2(T._xor(body, mask)) + params[rest:]
                sess = (sh, s, nonce_c, attrs, key)
        else:
            params = cmd[off:]
        out_h, rparams = getattr(self, f"cc_{cc:x}")(handles, params, sess)
        if tag == T.TPM_ST_NO_SESSIONS:
            body = b"".join(struct.pack(">I", h) for h in out_h) + rparams
            return struct.pack(">HII", T.TPM_ST_NO_SESSIONS, 10 + len(body), 0) + body
        if sess is None:
            rauth = T._b2(b"") + bytes([T.ATTR_CONTINUE]) + T._b2(b"")
        else:
            sh, s, nonce_c, attrs, key = sess
            nonce_t = os.urandom(32)
            if attrs & T.ATTR_ENCRYPT:
                body, rest = _take2(rparams, 0)
                mask = T.kdfa(key, b"XOR", nonce_t, nonce_c, len(body) * 8)
                rparams = T._b2(T._xor(body, mask)) + rparams[rest:]
            if self.tamper_unseal and cc == T.CC_UNSEAL:
                rparams = rparams[:-1] + bytes([rparams[-1] ^ 1])      # alguien en medio cambia un bit
            rp = hashlib.sha256(struct.pack(">II", 0, cc) + rparams).digest()
            rmac = hmac.new(key, rp + nonce_t + nonce_c + bytes([attrs]), hashlib.sha256).digest()
            s["nonce"] = nonce_t
            rauth = T._b2(nonce_t) + bytes([attrs]) + T._b2(rmac)
            if not attrs & T.ATTR_CONTINUE:
                self.sessions.pop(sh, None)
        body = b"".join(struct.pack(">I", h) for h in out_h) + struct.pack(">I", len(rparams)) + rparams + rauth
        return struct.pack(">HII", T.TPM_ST_SESSIONS, 10 + len(body), 0) + body

    # ── comandos ──
    def cc_131(self, handles, params, sess):           # CreatePrimary
        assert handles == [T.TPM_RH_OWNER]
        _sens, o = _take2(params, 0)
        tmpl, o = _take2(params, o)
        assert tmpl == T.srk_template()
        pub = tmpl[:-4] + T._b2(self.q[0].to_bytes(32, "big")) + T._b2(self.q[1].to_bytes(32, "big"))
        h = self._new(0x80000000)
        self.objects[h] = {"pub": pub, "primary": True}
        tk = struct.pack(">HI", 0x8021, T.TPM_RH_OWNER) + T._b2(b"")
        return [h], T._b2(pub) + T._b2(b"") + T._b2(b"") + tk + T._b2(T.name_of(pub))

    def cc_176(self, handles, params, sess):           # StartAuthSession
        nonce_c, o = _take2(params, 0)
        enc, o = _take2(params, o)
        ex, eo = _take2(enc, 0)
        ey, _ = _take2(enc, eo)
        stype = params[o]
        assert params[o + 1:o + 7] == struct.pack(">HHH", T.TPM_ALG_XOR, T.TPM_ALG_SHA256, T.TPM_ALG_SHA256)
        zx, _zy = _affine(p256._mul2(0, self.d, (int.from_bytes(ex, "big"), int.from_bytes(ey, "big"), 1)))
        salt = T.kdfe(zx.to_bytes(32, "big"), b"SECRET", ex, self.q[0].to_bytes(32, "big"), 256)
        nonce_t = os.urandom(32)
        h = self._new(0x03000000 if stype == T.TPM_SE_POLICY else 0x02000000)
        self.sessions[h] = {"key": T.kdfa(salt, b"ATH", nonce_t, nonce_c, 256), "nonce": nonce_t,
                            "policy": b"\0" * 32, "is_policy": stype == T.TPM_SE_POLICY}
        return [h], T._b2(nonce_t)

    def _priv(self, parent: int, pub: bytes, data: bytes) -> bytes:
        k = hmac.new(self.seed, b"priv|" + T.name_of(self.objects[parent]["pub"]) + T.name_of(pub),
                     hashlib.sha256).digest()
        ct = T._xor(data, T._stream(k, len(data)))
        return hmac.new(k, ct, hashlib.sha256).digest() + ct

    def cc_153(self, handles, params, sess):           # Create
        sens, o = _take2(params, 0)
        auth, so = _take2(sens, 0)
        data, _ = _take2(sens, so)
        pub, o = _take2(params, o)
        tk = struct.pack(">HI", 0x8021, T.TPM_RH_OWNER) + T._b2(b"")
        return [], T._b2(self._priv(handles[0], pub, T._b2(auth) + data)) + T._b2(pub) + T._b2(b"") + T._b2(b"") + tk

    def cc_157(self, handles, params, sess):           # Load
        priv, o = _take2(params, 0)
        pub, _ = _take2(params, o)
        k = hmac.new(self.seed, b"priv|" + T.name_of(self.objects[handles[0]]["pub"]) + T.name_of(pub),
                     hashlib.sha256).digest()
        if not hmac.compare_digest(priv[:32], hmac.new(k, priv[32:], hashlib.sha256).digest()):
            raise _Rc(RC_INTEGRITY)
        h = self._new(0x80000000)
        plain = T._xor(priv[32:], T._stream(k, len(priv) - 32))
        auth, o = _take2(plain, 0)
        self.objects[h] = {"pub": pub, "data": plain[o:], "auth": auth}
        return [h], T._b2(T.name_of(pub))

    def cc_16b(self, handles, params, sess):           # PolicyAuthValue
        s = self.sessions[handles[0]]
        s["policy"] = hashlib.sha256(s["policy"] + struct.pack(">I", T.CC_POLICY_AUTH_VALUE)).digest()
        s["auth_needed"] = True
        return [], b""

    def cc_17f(self, handles, params, sess):           # PolicyPCR
        _d, o = _take2(params, 0)
        sel = params[o:]
        bank = struct.unpack(">H", sel[4:6])[0]
        bits = sel[7:10]
        vals = b"".join(self.pcr[bank][i] for i in range(24) if bits[i // 8] >> (i % 8) & 1)
        s = self.sessions[handles[0]]
        s["policy"] = hashlib.sha256(s["policy"] + struct.pack(">I", T.CC_POLICY_PCR) + sel
                                     + hashlib.sha256(vals).digest()).digest()
        return [], b""

    def cc_15e(self, handles, params, sess):           # Unseal
        o = self.objects[handles[0]]
        _typ, _alg, _attrs = struct.unpack(">HHI", o["pub"][:8])
        policy, _ = _take2(o["pub"], 8)
        if sess is None or not hmac.compare_digest(sess[1]["policy"], policy):
            raise _Rc(RC_POLICY_FAIL_S1)
        return [], T._b2(o["data"])

    def cc_181(self, handles, params, sess):           # ReadClock
        return [], struct.pack(">QQIIB", 0, 0, 1, 0, 1)

    def cc_17e(self, handles, params, sess):           # PCR_Read
        bank = struct.unpack(">H", params[4:6])[0]
        bits = params[7:10]
        if bank not in self.pcr:
            return [], struct.pack(">I", 0) + struct.pack(">I", 0) + struct.pack(">I", 0)
        vals = [self.pcr[bank][i] for i in range(24) if bits[i // 8] >> (i % 8) & 1]
        return [], struct.pack(">I", 0) + params + struct.pack(">I", len(vals)) + b"".join(T._b2(v) for v in vals)

    def cc_182(self, handles, params, sess):           # PCR_Extend
        bank = struct.unpack(">H", params[4:6])[0]
        dig = params[6:6 + 32]
        self.pcr[bank][handles[0]] = hashlib.sha256(self.pcr[bank][handles[0]] + dig).digest()
        return [], b""

    def cc_165(self, handles, params, sess):           # FlushContext
        h = struct.unpack(">I", params[:4])[0]
        self.objects.pop(h, None)
        self.sessions.pop(h, None)
        return [], b""


class _Rc(Exception):
    def __init__(self, rc):
        super().__init__(hex(rc))
        self.rc = rc


def patch_tpm(tc, fake: FakeTPM2 | None = None, raw=None) -> FakeTPM2:
    """Pone el TPM de mentira debajo de tpmseal durante la prueba `tc` (y un directorio de estado propio si no lo hay:
    ahí va el valor de autorización). `raw`: otro transporte (para inyectar errores); por omisión, el del TPM."""
    import shutil
    import tempfile
    from unittest import mock
    fake = fake or FakeTPM2()
    if not os.environ.get("ARX_STATE_DIR"):
        d = tempfile.mkdtemp(prefix="arx-tpmfake-")
        tc.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d})
        p.start()
        tc.addCleanup(p.stop)
    for p in (mock.patch.object(T, "TEST_DEVICE", "/dev/fake-tpmrm0"),
              mock.patch.object(T._Tpm, "__enter__", lambda s: s),
              mock.patch.object(T._Tpm, "_raw", (lambda s, cmd: raw(s, cmd)) if raw else (lambda s, cmd: fake.raw(cmd))),
              mock.patch.dict(T._state, {"available": None, "why": None, "at": 0.0}),
              mock.patch.dict(T._keys, {}, clear=True),
              mock.patch.dict(T._busy, {"until": 0.0}),
              mock.patch.object(T, "RETRY_FIRST_S", 0.001), mock.patch.object(T, "RETRY_BUDGET_S", 0.05)):
        p.start()
        tc.addCleanup(p.stop)
    return fake
