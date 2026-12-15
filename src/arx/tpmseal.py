"""Arx · tpmseal — un secreto que solo abre ESTA máquina (TPM2), con degradación limpia; y lo que no se puede volver atrás.

Pista canarios (R5): una copia del disco o un respaldo de /var/lib/arx se llevaba en claro la llave de los canarios.
Donde hay TPM2 y somos root, el secreto se cifra con una llave que vive en el TPM de esta máquina: el sobre copiado a
otra máquina no abre, y el nombre va atado dentro (un sobre no se hace pasar por otro).

0.1.2 · lim-confianza (revisión de L3, «reiniciar el gate»): el superconjunto de esta pista.
  · `seal(name, data, pcrs="7")`: el sobre además atado a los PCR (el estado de arranque medido: Secure Boot y sus
    llaves con el 7): con otro arranque (otro núcleo sin firmar, otra cadena) no abre;
  · `NVCounter`: un contador MONOTÓNICO en la NVRAM del TPM (TPM2_NV_DefineSpace/Increment/Read por /dev/tpmrm0, en
    Python puro: sin tpm2-tools). Solo sube; ni root ni un disco restaurado lo bajan;
  · `state_seal(name, obj)` / `state_open(name, obj)`: un estado (el del gate) con un MAC cuya llave está sellada al TPM
    (y a los PCR) y el valor del contador dentro. Un fichero de estado restaurado de una copia anterior (para volver a
    poner a cero las esperas o los contadores) no casa con el contador; uno reescrito, no casa con el MAC.
Tercera revisión (T6): Arx sella y abre hablando con el TPM él mismo (abajo), no con systemd-creds del PATH.

Degradación (nunca un fallo): sin TPM o sin root, `seal` devuelve el secreto dentro de un sobre «plain» (un fichero
0600 de root: protegido de los usuarios, no de una copia del disco) y el estado va sin MAC de TPM (lo dice `status()` y
lo enseña arx doctor).

Lo que esto NO cierra (la imposibilidad conocida, mitigada): root VIVO puede pedirle al TPM lo mismo que Arx. El LSM de
Arx (bpflsm) avisa (o, endurecido, niega) a quien abre /dev/tpm* sin ser Arx ni un usuario legítimo conocido, y el gate
avisa al arrancar de quien ya lo tenía abierto. Y root que además REINICIA (o arranca otro sistema con el mismo arranque
medido) antes de que Arx vuelva puede abrir lo sellado: el PCR 7 ata a la cadena de arranque, no a quién la usa. Contra
eso, el testigo (el estado que se sube a un testigo no se reescribe sin que lo note) y el aviso crítico de un estado que
no cuadra. Lo que sí cierra: lo que sale del disco (una copia, un respaldo), otra máquina, otro arranque medido y un
estado de antes restaurado.

API compartida: available(), seal(name, data[, pcrs]), unseal(name, blob). Solo la biblioteca estándar.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading

HEADER = b"arx-sealed-v1"          # «plain» (sin TPM); los «tpm2» de systemd-creds de las pruebas de 0.1.2 ya no abren
HEADER2 = b"arx-sealed-v2"         # T6: sellado por Arx con el TPM, sin systemd-creds
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_PCRS = re.compile(r"[0-9]{1,2}(\+[0-9]{1,2}){0,7}")
_state: dict = {"available": None, "why": None}
DEFAULT_PCRS = "7"
DEVICES = ("/dev/tpmrm0", "/dev/tpm0")


def _device() -> str | None:
    if os.environ.get("ARX_TPM_DEVICE"):          # pruebas y laboratorio (swtpm)
        return os.environ["ARX_TPM_DEVICE"]
    return next((d for d in DEVICES if os.path.exists(d)), None)


def available() -> bool:
    """¿Hay un TPM 2.0 que Arx puede usar aquí (y somos root)? Se prueba una vez por proceso: crear la llave primaria
    de almacenamiento (la del propietario; sin contraseña del propietario puesta)."""
    if _state["available"] is None:
        ok, why = False, None
        dev = _device()
        if dev and (os.geteuid() == 0 or os.environ.get("ARX_TPM_DEVICE")):
            try:
                with _Tpm(dev) as t:
                    h, _pub, _name = t.create_primary()
                    t.flush(h)
                ok = True
            except (OSError, TPMError) as e:
                why = str(e)[:160]
        else:
            why = "no TPM device" if not dev else "not root"
        _state.update(available=ok, why=why)
    return _state["available"]


def seal(name: str, data: bytes, pcrs: str | None = None) -> bytes:
    """El sobre de `data` atado a `name` (y, con `pcrs`, al estado de arranque medido): con TPM2, sellado por Arx (una
    llave de 32 octetos en un objeto del TPM bajo su llave primaria, con política PolicyPCR; `data`, cifrado y
    autenticado con ella); sin él, «plain» (degradación limpia)."""
    if not _NAME.fullmatch(name):
        raise ValueError("bad credential name")
    if pcrs is not None and not _PCRS.fullmatch(pcrs):
        raise ValueError("bad pcr list")
    if available():
        try:
            return _seal_tpm(name, bytes(data), [int(x) for x in pcrs.split("+")] if pcrs else [])
        except (OSError, TPMError, ValueError):
            pass
    return HEADER + b" plain\n" + bytes(data).hex().encode("ascii")


def sealed_kind(blob: bytes) -> str | None:
    """«tpm2», «plain» o None (no es un sobre)."""
    head = bytes(blob).partition(b"\n")[0].split()
    if len(head) == 2 and head[0] in (HEADER, HEADER2):
        return head[1].decode("ascii", "replace")
    return None


def unseal(name: str, blob: bytes) -> bytes:
    """El secreto; ValueError si no abre (otra máquina u otro TPM, otro arranque medido, otro nombre, sobre roto, el
    TPM borrado)."""
    head, _, body = bytes(blob).partition(b"\n")
    parts = head.split()
    if len(parts) != 2 or parts[0] not in (HEADER, HEADER2) or not _NAME.fullmatch(name):
        raise ValueError("not a sealed blob")
    if parts == [HEADER, b"plain"]:
        try:
            return bytes.fromhex(body.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            raise ValueError("broken plain blob") from None
    if parts != [HEADER2, b"tpm2"]:
        raise ValueError("cannot open this blob here")
    try:
        return _unseal_tpm(name, body)
    except (OSError, TPMError, KeyError, TypeError, struct.error) as e:
        raise ValueError(f"the TPM2 blob does not open on this machine ({e})"[:200]) from None


# ── TPM 2.0 en Python puro: sellar y abrir (tercera revisión de L3, T6) ────────────────────────────────────────────
# Antes, systemd-creds del PATH (otro programa, buscado donde dijera el entorno, y un formato que cualquier unidad con
# LoadCredentialEncrypted= puede pedirle a systemd que abra). Ahora Arx habla con el TPM por /dev/tpmrm0:
#   · una llave primaria de almacenamiento ECC P-256 creada CADA VEZ de la jerarquía del propietario (la misma plantilla
#     da la misma llave mientras no se borre el TPM). Nunca un manejador persistente: root podría poner en 0x81000001
#     una llave importada cuya parte privada conoce, y con ella descifrar lo sellado debajo. Su nombre va en el sobre:
#     otra llave (el TPM borrado, otra máquina) no lo abre;
#   · un objeto «sealed data» (keyedhash, sin userWithAuth: solo lo abre su política) con PolicyPCR sobre los PCR
#     pedidos (7 por omisión: Secure Boot y sus llaves) en el banco SHA-256 (SHA-1 si es el único);
#   · sesiones SALADAS con la llave primaria (ECDH P-256 + KDFe) y cifrado de parámetros XOR (KDFa sobre la llave de la
#     sesión): el secreto no cruza en claro el bus del TPM ni al sellarlo ni al abrirlo, y la respuesta de Unseal se
#     comprueba con su HMAC (quien esté en medio ni la lee ni la cambia);
#   · dentro va «nombre ‖ 0 ‖ llave»: un sobre no se hace pasar por otro. Lo sellado se cifra con esa llave (HMAC-SHA256
#     en modo contador) y se autentica (HMAC-SHA256).
# Referencias: TPM 2.0 Library, partes 1 (19.6 HMAC, 21 cifrado de parámetros, 11.4.10 KDFa/KDFe, anexo C.6 sal ECC),
# 2 (estructuras) y 3 (comandos). Probado contra swtpm (libtpms, la implementación de referencia) en una VM.
TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002
TPM_RH_OWNER = 0x40000001
TPM_RH_NULL = 0x40000007
TPM_RS_PW = 0x40000009
TPM_ALG_SHA1 = 0x0004
TPM_ALG_AES = 0x0006
TPM_ALG_KEYEDHASH = 0x0008
TPM_ALG_XOR = 0x000A
TPM_ALG_SHA256 = 0x000B
TPM_ALG_NULL = 0x0010
TPM_ALG_ECC = 0x0023
TPM_ALG_CFB = 0x0043
TPM_ECC_NIST_P256 = 0x0003
CC_CREATE_PRIMARY = 0x00000131
CC_CREATE = 0x00000153
CC_LOAD = 0x00000157
CC_UNSEAL = 0x0000015E
CC_FLUSH = 0x00000165
CC_START_AUTH = 0x00000176
CC_PCR_READ = 0x0000017E
CC_POLICY_PCR = 0x0000017F
TPM_SE_HMAC, TPM_SE_POLICY = 0x00, 0x01
ATTR_CONTINUE, ATTR_DECRYPT, ATTR_ENCRYPT = 0x01, 0x20, 0x40
# fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
SRK_ATTRS = 0x00000002 | 0x00000010 | 0x00000020 | 0x00000040 | 0x00000400 | 0x00010000 | 0x00020000
# fixedTPM | fixedParent | noDA (sin userWithAuth: solo la política lo abre)
SEALED_ATTRS = 0x00000002 | 0x00000010 | 0x00000400
MAX_SEALED = 128                    # MAX_SYM_DATA


class TPMError(Exception):
    def __init__(self, rc: int, what: str = ""):
        super().__init__(f"TPM rc=0x{rc:x} {what}".strip())
        self.rc = rc


def _b2(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + bytes(data)


def _take2(buf: bytes, off: int) -> tuple[bytes, int]:
    n = struct.unpack(">H", buf[off:off + 2])[0]
    if off + 2 + n > len(buf):
        raise TPMError(-1, "short TPM2B")
    return buf[off + 2:off + 2 + n], off + 2 + n


def kdfa(key: bytes, label: bytes, ctx_u: bytes, ctx_v: bytes, bits: int) -> bytes:
    """KDFa con SHA-256 (parte 1, 11.4.10.2): HMAC en modo contador; la etiqueta con su cero final."""
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack(">I", i) + label + b"\0" + ctx_u + ctx_v + struct.pack(">I", bits),
                        hashlib.sha256).digest()
        i += 1
    return out[:(bits + 7) // 8]


def kdfe(z: bytes, label: bytes, party_u: bytes, party_v: bytes, bits: int) -> bytes:
    """KDFe con SHA-256 (parte 1, 11.4.10.3): el KDF de un solo paso de SP 800-56A."""
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hashlib.sha256(struct.pack(">I", i) + z + label + b"\0" + party_u + party_v).digest()
        i += 1
    return out[:(bits + 7) // 8]


def _xor(data: bytes, mask: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, mask))


def _pcr_select(bank: int, pcrs: list[int]) -> bytes:
    bits = bytearray(3)
    for p in pcrs:
        bits[p // 8] |= 1 << (p % 8)
    return struct.pack(">IHB", 1, bank, 3) + bytes(bits)


def srk_template() -> bytes:
    """La plantilla de la llave primaria (TPMT_PUBLIC): ECC P-256, restringida, de descifrar, AES-128-CFB; la de
    almacenamiento de siempre (la misma que usan systemd y tpm2-tss), con `unique` vacío."""
    return struct.pack(">HHI", TPM_ALG_ECC, TPM_ALG_SHA256, SRK_ATTRS) + _b2(b"") + \
        struct.pack(">HHH", TPM_ALG_AES, 128, TPM_ALG_CFB) + struct.pack(">HHH", TPM_ALG_NULL, TPM_ECC_NIST_P256,
                                                                          TPM_ALG_NULL) + _b2(b"") + _b2(b"")


def sealed_template(policy: bytes) -> bytes:
    return struct.pack(">HHI", TPM_ALG_KEYEDHASH, TPM_ALG_SHA256, SEALED_ATTRS) + _b2(policy) + \
        struct.pack(">H", TPM_ALG_NULL) + _b2(b"")


def name_of(tpmt_public: bytes) -> bytes:
    return struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(tpmt_public).digest()


def ecc_point(tpmt_public: bytes) -> tuple[int, int]:
    """El punto público de una llave ECC (TPMT_PUBLIC), comprobado en la curva P-256."""
    from arx import p256
    typ, _alg, _attrs = struct.unpack(">HHI", tpmt_public[:8])
    if typ != TPM_ALG_ECC:
        raise TPMError(-1, "not an ECC key")
    _pol, off = _take2(tpmt_public, 8)
    sym = struct.unpack(">H", tpmt_public[off:off + 2])[0]
    off += 2 + (4 if sym != TPM_ALG_NULL else 0)
    scheme = struct.unpack(">H", tpmt_public[off:off + 2])[0]
    off += 2 + (2 if scheme != TPM_ALG_NULL else 0)
    curve = struct.unpack(">H", tpmt_public[off:off + 2])[0]
    off += 2
    kdf = struct.unpack(">H", tpmt_public[off:off + 2])[0]
    off += 2 + (2 if kdf != TPM_ALG_NULL else 0)
    x, off = _take2(tpmt_public, off)
    y, off = _take2(tpmt_public, off)
    px, py = int.from_bytes(x, "big"), int.from_bytes(y, "big")
    if curve != TPM_ECC_NIST_P256 or len(x) != 32 or len(y) != 32 or not p256.on_curve(px, py):
        raise TPMError(-1, "bad ECC point")
    return px, py


def ecdh_salt(point: tuple[int, int], d: int | None = None) -> tuple[bytes, bytes]:
    """(sal, secreto cifrado para TPM2_StartAuthSession): ECDH efímero con la llave del TPM y KDFe «SECRET» (parte 1,
    anexo C.6.1)."""
    from arx import p256
    d = d if d is not None else secrets.randbelow(p256.N - 1) + 1

    def affine(j):
        x, y, z = j
        zi = pow(z, -1, p256.P)
        return x * zi * zi % p256.P, y * zi * zi * zi % p256.P
    ex, ey = affine(p256._mul2(d, 0, (point[0], point[1], 1)))
    zx, _zy = affine(p256._mul2(0, d, (point[0], point[1], 1)))
    e_x, e_y = ex.to_bytes(32, "big"), ey.to_bytes(32, "big")
    salt = kdfe(zx.to_bytes(32, "big"), b"SECRET", e_x, point[0].to_bytes(32, "big"), 256)
    return salt, _b2(_b2(e_x) + _b2(e_y))


class _Session:
    def __init__(self, handle: int, nonce_tpm: bytes, key: bytes, policy: bool):
        self.handle, self.nonce_tpm, self.key, self.policy = handle, nonce_tpm, key, policy
        self.nonce_caller = b""


class _Tpm:
    """Una conexión al TPM (con /dev/tpmrm0, lo cargado se descarga solo al cerrarla; con /dev/tpm0, a mano)."""

    def __init__(self, device: str):
        self.device = device
        self.fd = -1
        self.loaded: list[int] = []

    def __enter__(self):
        if not self.device:
            raise OSError("no TPM device")
        self.fd = os.open(self.device, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
        return self

    def __exit__(self, *exc):
        for h in reversed(self.loaded):
            try:
                self.flush(h)
            except (OSError, TPMError):
                pass
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def _raw(self, cmd: bytes) -> bytes:
        os.write(self.fd, cmd)
        return os.read(self.fd, 4096)

    def _xfer(self, cmd: bytes) -> bytes:
        resp = self._raw(cmd)
        if len(resp) < 10:
            raise TPMError(-1, "short response")
        _tag, size, rc = struct.unpack(">HII", resp[:10])
        if rc != 0:
            raise TPMError(rc)
        return resp[10:size]

    def run(self, cc: int, handles: list[int], params: bytes, names: list[bytes] | None = None,
            session: _Session | None = None, attrs: int = 0, pw: bool = False, out_handles: int = 0,
            encrypt_first: bool = False) -> tuple[list[int], bytes]:
        """Un comando. `session`: una sesión salada (HMAC o de política) que autoriza el primer manejador; `pw`: la
        de contraseña vacía. Con ATTR_DECRYPT el primer parámetro va cifrado; con ATTR_ENCRYPT, el de la respuesta."""
        hdr = b"".join(struct.pack(">I", h) for h in handles)
        if session is not None:
            session.nonce_caller = secrets.token_bytes(32)
            if attrs & ATTR_DECRYPT:
                body, rest = _take2(params, 0)
                mask = kdfa(session.key, b"XOR", session.nonce_caller, session.nonce_tpm, len(body) * 8)
                params = _b2(_xor(body, mask)) + params[rest:]
            cp = hashlib.sha256(struct.pack(">I", cc) + b"".join(names or []) + params).digest()
            mac = hmac.new(session.key, cp + session.nonce_caller + session.nonce_tpm + bytes([attrs]),
                           hashlib.sha256).digest()
            auth = struct.pack(">I", session.handle) + _b2(session.nonce_caller) + bytes([attrs]) + _b2(mac)
        elif pw:
            auth = struct.pack(">I", TPM_RS_PW) + _b2(b"") + bytes([ATTR_CONTINUE]) + _b2(b"")
        else:
            auth = None
        tag = TPM_ST_SESSIONS if auth is not None else TPM_ST_NO_SESSIONS
        body = hdr + (struct.pack(">I", len(auth)) + auth if auth is not None else b"") + params
        out = self._xfer(struct.pack(">HII", tag, 10 + len(body), cc) + body)
        rh = [struct.unpack(">I", out[4 * i:4 * i + 4])[0] for i in range(out_handles)]
        out = out[4 * out_handles:]
        if tag == TPM_ST_NO_SESSIONS:
            return rh, out
        psize = struct.unpack(">I", out[:4])[0]
        rparams, rauth = out[4:4 + psize], out[4 + psize:]
        if session is not None:
            nonce_tpm, off = _take2(rauth, 0)
            rattrs = rauth[off]
            rmac, _ = _take2(rauth, off + 1)
            rp = hashlib.sha256(struct.pack(">II", 0, cc) + rparams).digest()
            want = hmac.new(session.key, rp + nonce_tpm + session.nonce_caller + bytes([rattrs]),
                            hashlib.sha256).digest()
            if not hmac.compare_digest(rmac, want):
                raise TPMError(-1, "response HMAC does not match")
            session.nonce_tpm = nonce_tpm
            if attrs & ATTR_ENCRYPT:
                body, rest = _take2(rparams, 0)
                mask = kdfa(session.key, b"XOR", nonce_tpm, session.nonce_caller, len(body) * 8)
                rparams = _b2(_xor(body, mask)) + rparams[rest:]
        return rh, rparams

    def flush(self, handle: int) -> None:
        self.run(CC_FLUSH, [], struct.pack(">I", handle))
        if handle in self.loaded:
            self.loaded.remove(handle)

    def create_primary(self) -> tuple[int, bytes, bytes]:
        """(manejador, TPMT_PUBLIC, nombre) de la llave primaria de almacenamiento, siempre recién creada."""
        sens = _b2(_b2(b"") + _b2(b""))
        params = sens + _b2(srk_template()) + _b2(b"") + struct.pack(">I", 0)
        (h,), out = self.run(CC_CREATE_PRIMARY, [TPM_RH_OWNER], params, pw=True, out_handles=1)
        self.loaded.append(h)
        pub, _ = _take2(out, 0)
        return h, pub, name_of(pub)

    def start_session(self, salt_key: int, salt_pub: bytes, policy: bool) -> _Session:
        salt, enc = ecdh_salt(ecc_point(salt_pub))
        nonce = secrets.token_bytes(32)
        params = _b2(nonce) + enc + bytes([TPM_SE_POLICY if policy else TPM_SE_HMAC]) + \
            struct.pack(">HHH", TPM_ALG_XOR, TPM_ALG_SHA256, TPM_ALG_SHA256)
        (h,), out = self.run(CC_START_AUTH, [salt_key, TPM_RH_NULL], params, out_handles=1)
        self.loaded.append(h)
        nonce_tpm, _ = _take2(out, 0)
        key = kdfa(salt, b"ATH", nonce_tpm, nonce, 256)
        return _Session(h, nonce_tpm, key, policy)

    def pcr_read(self, pcrs: list[int]) -> tuple[int, list[bytes]]:
        """(banco, valores) de esos PCR: SHA-256 si el TPM lo tiene, si no SHA-1."""
        for bank in (TPM_ALG_SHA256, TPM_ALG_SHA1):
            _rh, out = self.run(CC_PCR_READ, [], _pcr_select(bank, pcrs))
            count = struct.unpack(">I", out[4:8])[0]
            off = 8 + count * 6
            n = struct.unpack(">I", out[off:off + 4])[0]
            off += 4
            vals = []
            for _ in range(n):
                v, off = _take2(out, off)
                vals.append(v)
            if len(vals) == len(pcrs):
                return bank, vals
        raise TPMError(-1, "no PCR bank")


def pcr_policy(bank: int, pcrs: list[int], values: list[bytes]) -> bytes:
    """El resumen de política de TPM2_PolicyPCR sobre esos valores (parte 3, 23.7). Sin PCR, el de una sesión de política
    sin nada (32 ceros): atado solo al TPM."""
    if not pcrs:
        return b"\0" * 32
    digest = hashlib.sha256(b"".join(values)).digest()
    return hashlib.sha256(b"\0" * 32 + struct.pack(">I", CC_POLICY_PCR) + _pcr_select(bank, pcrs) + digest).digest()


def _stream(key: bytes, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(key, b"arx-seal-stream|" + struct.pack(">Q", i), hashlib.sha256).digest()
        i += 1
    return out[:n]


def _seal_tpm(name: str, data: bytes, pcrs: list[int]) -> bytes:
    k = secrets.token_bytes(32)
    inner = name.encode("ascii") + b"\0" + k
    if len(inner) > MAX_SEALED:
        raise ValueError("name too long")
    with _Tpm(_device()) as t:
        primary, ppub, pname = t.create_primary()
        bank, values = t.pcr_read(pcrs) if pcrs else (TPM_ALG_SHA256, [])
        policy = pcr_policy(bank, pcrs, values)
        s = t.start_session(primary, ppub, policy=False)
        params = _b2(_b2(b"") + _b2(inner)) + _b2(sealed_template(policy)) + _b2(b"") + struct.pack(">I", 0)
        _rh, out = t.run(CC_CREATE, [primary], params, names=[pname], session=s, attrs=ATTR_CONTINUE | ATTR_DECRYPT)
        priv, off = _take2(out, 0)
        pub, _off = _take2(out, off)
    enc_key, mac_key = kdfa(k, b"arx-seal-enc", b"", b"", 256), kdfa(k, b"arx-seal-mac", b"", b"", 256)
    ct = _xor(data, _stream(enc_key, len(data)))
    env = {"v": 2, "srk": pname.hex(), "pub": pub.hex(), "priv": priv.hex(), "pcrs": pcrs, "bank": bank,
           "ct": ct.hex(), "tag": hmac.new(mac_key, name.encode() + b"\0" + ct, hashlib.sha256).hexdigest()}
    return HEADER2 + b" tpm2\n" + json.dumps(env, sort_keys=True, separators=(",", ":")).encode()


def _unseal_tpm(name: str, body: bytes) -> bytes:
    env = json.loads(body.decode("ascii"))
    pcrs = [int(x) for x in env.get("pcrs") or []]
    if any(not 0 <= p < 24 for p in pcrs) or len(pcrs) > 8:
        raise ValueError("bad pcr list")
    bank = int(env.get("bank") or TPM_ALG_SHA256)
    pub, priv = bytes.fromhex(env["pub"]), bytes.fromhex(env["priv"])
    with _Tpm(_device()) as t:
        primary, ppub, pname = t.create_primary()
        if not hmac.compare_digest(pname, bytes.fromhex(env["srk"])):
            raise TPMError(-1, "another storage key (TPM cleared, or another machine)")
        (item,), out = t.run(CC_LOAD, [primary], _b2(priv) + _b2(pub), pw=True, out_handles=1)
        t.loaded.append(item)
        s = t.start_session(primary, ppub, policy=True)
        if pcrs:
            t.run(CC_POLICY_PCR, [s.handle], _b2(b"") + _pcr_select(bank, pcrs))
        _rh, out = t.run(CC_UNSEAL, [item], b"", names=[name_of(pub)], session=s, attrs=ATTR_ENCRYPT)
        if s.handle in t.loaded:
            t.loaded.remove(s.handle)      # sin continueSession: el TPM ya la cerró
        inner, _ = _take2(out, 0)
    want = name.encode("ascii") + b"\0"
    if not inner.startswith(want) or len(inner) != len(want) + 32:
        raise ValueError("sealed for another name")
    k = inner[len(want):]
    ct = bytes.fromhex(env["ct"])
    enc_key, mac_key = kdfa(k, b"arx-seal-enc", b"", b"", 256), kdfa(k, b"arx-seal-mac", b"", b"", 256)
    if not hmac.compare_digest(hmac.new(mac_key, name.encode() + b"\0" + ct, hashlib.sha256).hexdigest(),
                               str(env.get("tag") or "")):
        raise ValueError("sealed data does not authenticate")
    return _xor(ct, _stream(enc_key, len(ct)))


# ── el contador monotónico en la NVRAM del TPM (TPM 2.0, parte 3), en Python puro ──────────────────────────────────
CC_NV_DEFINE = 0x0000012A
CC_NV_INCREMENT = 0x00000134
CC_NV_READ = 0x0000014E
CC_NV_READPUBLIC = 0x00000169
RC_NV_UNINITIALIZED = 0x014A
# TPMA_NV: OWNERWRITE | AUTHWRITE | TPM_NT_COUNTER (1 << 4) | OWNERREAD | AUTHREAD | NO_DA
NV_COUNTER_ATTRS = 0x00000002 | 0x00000004 | 0x00000010 | 0x00020000 | 0x00040000 | 0x02000000
NV_INDEX = 0x01005258           # rango del propietario (0x01000000-0x013FFFFF); 5258 = «RX»


def _pw_auth() -> bytes:
    """Una sesión de contraseña vacía (TPM_RS_PW): el índice se crea sin contraseña propia; lo que lo protege es que
    solo puede SUBIR."""
    one = struct.pack(">IHBH", TPM_RS_PW, 0, 0, 0)
    return struct.pack(">I", len(one)) + one


class NVCounter:
    """Un contador del TPM que solo sube. `device`: /dev/tpmrm0 (el gestor de recursos del núcleo)."""

    def __init__(self, index: int = NV_INDEX, device: str | None = None):
        self.index = index
        self.device = device or next((d for d in DEVICES if os.path.exists(d)), None)
        self._lock = threading.Lock()

    def _xfer(self, cmd: bytes) -> tuple[int, bytes]:
        if not self.device:
            raise TPMError(-1, "no TPM device")
        with self._lock:
            fd = os.open(self.device, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
            try:
                os.write(fd, cmd)
                resp = os.read(fd, 4096)
            finally:
                os.close(fd)
        if len(resp) < 10:
            raise TPMError(-1, "short response")
        _tag, size, rc = struct.unpack(">HII", resp[:10])
        return rc, resp[10:size]

    @staticmethod
    def _cmd(tag: int, cc: int, body: bytes) -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), cc) + body

    def defined(self) -> bool:
        rc, _ = self._xfer(self._cmd(TPM_ST_NO_SESSIONS, CC_NV_READPUBLIC, struct.pack(">I", self.index)))
        return rc == 0

    def define(self) -> None:
        public = struct.pack(">IHIHH", self.index, TPM_ALG_SHA256, NV_COUNTER_ATTRS, 0, 8)
        body = struct.pack(">I", TPM_RH_OWNER) + _pw_auth() + struct.pack(">H", 0) + \
            struct.pack(">H", len(public)) + public
        rc, _ = self._xfer(self._cmd(TPM_ST_SESSIONS, CC_NV_DEFINE, body))
        if rc != 0:
            raise TPMError(rc, "NV_DefineSpace (is the TPM owner password set?)")

    def increment(self) -> int:
        body = struct.pack(">II", self.index, self.index) + _pw_auth()
        rc, _ = self._xfer(self._cmd(TPM_ST_SESSIONS, CC_NV_INCREMENT, body))
        if rc != 0:
            raise TPMError(rc, "NV_Increment")
        return self.read()

    def read(self) -> int:
        body = struct.pack(">II", self.index, self.index) + _pw_auth() + struct.pack(">HH", 8, 0)
        rc, out = self._xfer(self._cmd(TPM_ST_SESSIONS, CC_NV_READ, body))
        if rc == RC_NV_UNINITIALIZED:
            return 0
        if rc != 0:
            raise TPMError(rc, "NV_Read")
        # parameterSize (UINT32) + TPM2B_MAX_NV_BUFFER (UINT16 + 8) + área de autorización de la respuesta
        if len(out) < 4 + 2 + 8:
            raise TPMError(-1, "short NV_Read")
        size = struct.unpack(">H", out[4:6])[0]
        if size != 8:
            raise TPMError(-1, "unexpected NV size")
        return struct.unpack(">Q", out[6:14])[0]

    def ensure(self) -> int:
        """Lo crea si no existe (y lo deja en 1); devuelve su valor."""
        if not self.defined():
            self.define()
            return self.increment()
        return self.read()


_nv: dict = {"counter": None, "why": None}


def nv_counter() -> NVCounter | None:
    """El contador de Arx si se puede usar aquí (root, un TPM y el índice creado o creable), o None (con el porqué)."""
    if _nv["counter"] is not None or _nv["why"] is not None:
        return _nv["counter"]
    if os.environ.get("ARX_TPM_DEVICE"):          # pruebas y laboratorio (swtpm)
        c = NVCounter(device=os.environ["ARX_TPM_DEVICE"])
    else:
        c = NVCounter()
    try:
        c.ensure()
        _nv["counter"] = c
    except (OSError, TPMError) as e:
        _nv["why"] = str(e)[:160]
    return _nv["counter"]


# ── un estado con MAC sellado y contador monotónico ─────────────────────────────────────────────────────────────────
def _canonical(obj: dict) -> bytes:
    return json.dumps({k: v for k, v in obj.items() if k != "tpm"}, sort_keys=True, separators=(",", ":"),
                      default=str).encode()


def _key_path(name: str):
    from arx import config
    return config.state_dir() / f"{name}.tpmkey"


_keys: dict = {}


def _state_key(name: str, create: bool) -> tuple[bytes | None, str]:
    """(llave del MAC, «tpm2» | «plain» | «lost»). La llave vive sellada al TPM y a los PCR por defecto en
    <estado>/<name>.tpmkey; en memoria, una vez abierta."""
    if name in _keys:
        return _keys[name]
    p = _key_path(name)
    try:
        blob = p.read_bytes()
    except OSError:
        blob = None
    if blob is not None:
        try:
            got = (unseal(name, blob), sealed_kind(blob) or "plain")
            _keys[name] = got
            return got
        except ValueError:
            if not create:
                return None, "lost"
            # no abre: otra máquina, otro arranque medido (un núcleo distinto, Secure Boot cambiado) o borrado del TPM
            lost = True
    else:
        lost = False
    if not create:
        return None, "lost" if lost else "plain"
    key = secrets.token_bytes(32)
    blob = seal(name, key, pcrs=DEFAULT_PCRS if available() else None)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
    os.replace(tmp, p)
    got = (key, sealed_kind(blob) or "plain")
    _keys[name] = got
    return (got[0], "lost") if lost else got


def nv_read() -> int | None:
    c = nv_counter() if available() else None
    if c is None:
        return None
    try:
        return c.read()
    except (OSError, TPMError):
        return None


def state_seal(name: str, obj: dict, nv: int | None = -1) -> dict:
    """`obj` con su sello `tpm`: {kind, nv, mac}. `nv`: el valor del contador que lleva (por omisión, el de ahora + 1:
    el contador sube DESPUÉS de escribir, con state_commit; un corte entre ambas cosas deja nv = contador + 1, que se
    acepta y lo iguala). El gate lo sube solo al arrancar y al pararse (la NVRAM del TPM no aguanta una escritura por
    código usado): dentro de su vida el fichero lo vigila él y lo reescribe si otro lo toca."""
    key, kind = _state_key(name, create=True)
    if nv == -1:
        cur = nv_read() if kind in ("tpm2", "lost") else None
        nv = cur + 1 if cur is not None else None
    body = {**obj}
    body["tpm"] = {"kind": kind if kind != "lost" else "tpm2", "nv": nv}
    mac = hmac.new(key or b"", _canonical(body) + json.dumps(body["tpm"], sort_keys=True).encode(),
                   hashlib.sha256).hexdigest()
    body["tpm"]["mac"] = mac
    return body


def state_commit(obj: dict) -> None:
    """Tras escribir el estado sellado: el contador sube hasta su nv."""
    nv = ((obj or {}).get("tpm") or {}).get("nv")
    c = nv_counter() if available() else None
    if c is None or not isinstance(nv, int):
        return
    try:
        cur = c.read()
        while cur < nv:
            cur = c.increment()
    except (OSError, TPMError):
        pass


def state_open(name: str, obj: dict) -> tuple[str, dict]:
    """(veredicto, estado sin el sello). Veredicto: «ok», «plain» (sin TPM: no se puede comprobar), «unsealed» (un
    estado de antes de sellar), «forged» (el MAC no casa: reescrito), «rolled_back» (el contador del TPM ya va por
    delante: un estado viejo restaurado) o «key_lost» (la llave no abre: otro arranque medido o el TPM borrado)."""
    body = dict(obj or {})
    seal_ = body.pop("tpm", None)
    if not isinstance(seal_, dict):
        return ("unsealed" if available() else "plain"), body
    key, kind = _state_key(name, create=False)
    if key is None:
        return ("key_lost" if kind == "lost" else "plain"), body
    want = hmac.new(key, _canonical(body) + json.dumps({k: v for k, v in seal_.items() if k != "mac"},
                                                      sort_keys=True).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(seal_.get("mac") or ""), want):
        return "forged", body
    nv = seal_.get("nv")
    if kind == "tpm2" and isinstance(nv, int):
        c = nv_counter()
        if c is not None:
            try:
                cur = c.read()
            except (OSError, TPMError):
                cur = None
            if cur is not None and nv < cur:
                return "rolled_back", body
            if cur is not None and nv > cur:
                state_commit({"tpm": seal_})   # un corte entre escribir y subir el contador: se iguala
    return ("ok" if kind == "tpm2" else "plain"), body


def secure_boot() -> bool | None:
    """¿Secure Boot activo? (la variable EFI SecureBoot; None sin EFI o sin poder leerla). Sin él, el PCR 7 no ata la
    llave a un arranque de confianza (revisión R6: se dice)."""
    import glob
    for p in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
        try:
            with open(p, "rb") as f:
                data = f.read(8)
            return bool(data[-1:] == b"\x01")
        except OSError:
            return None
    return None


def status() -> dict:
    """Para arx doctor: si hay TPM, si el contador se puede usar y por qué no, y si Secure Boot ata el arranque."""
    c = nv_counter() if available() else None
    return {"tpm2": available(), "nv": c is not None, "nv_why": _nv.get("why"), "pcrs": DEFAULT_PCRS,
            "secure_boot": secure_boot()}
