"""Arx · sshsig — verificar una firma hecha con una llave SSH (formato SSHSIG de `ssh-keygen -Y sign`), solo con la stdlib.

Para qué (revisión 0.1.2, 01-H1): el segundo factor de una cuenta de Arx era un TOTP cuyo secreto está en
/etc/arx/secrets.json: root lo lee y calcula el código. Una llave SSH no tiene ese problema: el servidor guarda solo la
mitad pública y comprueba una firma sobre un desafío; el secreto vive en el equipo de la persona o, mejor, dentro de una
llave de hardware FIDO2 de la que no puede salir. No se inventa nada: es el formato que OpenSSH usa para firmar ficheros
y commits de git (PROTOCOL.sshsig), y lo firma `ssh-keygen`, que ya está en cualquier portátil.

Llaves aceptadas (las que se verifican sin dependencias y sin RSA):
  · ssh-ed25519                            una llave de fichero
  · ecdsa-sha2-nistp256                    ídem
  · sk-ssh-ed25519@openssh.com             FIDO2 (YubiKey, Solo, Nitrokey…): cada firma pide tocar la llave
  · sk-ecdsa-sha2-nistp256@openssh.com     FIDO2 de las que solo traen P-256

Lo que se comprueba, y por qué:
  · el espacio de nombres es exactamente el pedido («arx»): una firma hecha para git o para un fichero no vale aquí;
  · la llave que viene dentro de la firma es, byte a byte, la que la cuenta dio de alta;
  · el algoritmo de la firma es el de la llave (sin confusiones entre tipos);
  · en las llaves FIDO2, que la firma dice que alguien TOCÓ la llave (bit UP) y, si la cuenta la dio de alta con PIN,
    que se verificó a la persona (bit UV). El contador de la llave se devuelve para quien quiera vigilar clones;
  · nada de más: ni bytes de sobra, ni longitudes sin tope.

`verify` nunca lanza: lo que no se entiende es «no».
"""
from __future__ import annotations

import base64
import hashlib
import socket
import struct

from arx import ed25519, p256

MAGIC = b"SSHSIG"
VERSION = 1
NAMESPACE = "arx"
ED25519, ECDSA = "ssh-ed25519", "ecdsa-sha2-nistp256"
SK_ED25519, SK_ECDSA = "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"
KEY_TYPES = (ED25519, ECDSA, SK_ED25519, SK_ECDSA)
HARDWARE_TYPES = (SK_ED25519, SK_ECDSA)
HASHES = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}
FLAG_UP, FLAG_UV = 0x01, 0x04
MAX_ARMORED = 8192            # una firma armada ocupa ~300-700 bytes
MAX_FIELD = 2048
BEGIN, END = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"


class _Bad(Exception):
    pass


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.i = bytes(data), 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.data):
            raise _Bad("short")
        out = self.data[self.i:self.i + n]
        self.i += n
        return out

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def string(self) -> bytes:
        n = self.u32()
        if n > MAX_FIELD:
            raise _Bad("long")
        return self.take(n)

    def done(self) -> bool:
        return self.i == len(self.data)

    def end(self) -> None:
        if not self.done():
            raise _Bad("trailing")


def _string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _mpint(b: bytes) -> int:
    """Un mpint de SSH positivo (complemento a dos, big-endian), sin relleno de más."""
    if not b or len(b) > 33 or b[0] & 0x80 or (len(b) > 1 and b[0] == 0 and not b[1] & 0x80):
        raise _Bad("mpint")
    return int.from_bytes(b, "big")


# ── llaves públicas ──────────────────────────────────────────────────────────
def parse_blob(blob: bytes) -> dict:
    """{type, public, application} de una llave pública en su forma binaria; _Bad si no es una de las aceptadas o no
    es una clave válida (un punto que no está en la curva, una clave de orden pequeño)."""
    r = _Reader(blob)
    typ = r.string().decode("ascii", "replace")
    if typ not in KEY_TYPES:
        raise _Bad("type")
    if typ in (ECDSA, SK_ECDSA):
        if r.string() != b"nistp256":
            raise _Bad("curve")
        public = r.string()
        if p256.decode_point(public) is None:
            raise _Bad("point")
    else:
        public = r.string()
        if not ed25519.valid_public(public):
            raise _Bad("point")
    app = r.string() if typ in HARDWARE_TYPES else b""
    r.end()
    return {"type": typ, "public": public, "application": app}


def parse_public(line: str) -> dict:
    """Una línea «tipo base64 [comentario]» como las de ~/.ssh/*.pub → {type, blob (base64), fp, comment, hardware}.
    ValueError con el motivo (en inglés, corto: quien llama lo traduce) si no vale."""
    parts = str(line or "").strip().split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise ValueError("type")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise ValueError("base64") from None
    try:
        k = parse_blob(blob)
    except _Bad as e:
        raise ValueError(str(e)) from None
    if k["type"] != parts[0]:
        raise ValueError("mismatch")
    return {"type": k["type"], "blob": base64.b64encode(blob).decode(), "fp": fingerprint(blob),
            "comment": " ".join(parts[2:])[:60], "hardware": k["type"] in HARDWARE_TYPES}


def fingerprint(blob: bytes) -> str:
    """La huella que enseña `ssh-keygen -l`: SHA256:… del blob."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


# ── la firma ─────────────────────────────────────────────────────────────────
def dearmor(text) -> bytes | None:
    """Los bytes de una firma pegada: con su armadura (-----BEGIN SSH SIGNATURE-----), o solo el base64. Tolera
    espacios, saltos de línea de Windows y texto alrededor (el eco de la terminal)."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(text, str) or len(text) > MAX_ARMORED:
        return None
    if BEGIN in text:
        body = text.split(BEGIN, 1)[1]
        if END not in body:
            return None
        text = body.split(END, 1)[0]
    try:
        raw = base64.b64decode("".join(text.split()), validate=True)
    except ValueError:
        return None
    return raw if raw.startswith(MAGIC) else None


def signed_data(namespace: str, hash_alg: str, message: bytes, reserved: bytes = b"") -> bytes:
    """Lo que de verdad firma la llave (PROTOCOL.sshsig §3)."""
    return (MAGIC + _string(namespace.encode()) + _string(reserved) + _string(hash_alg.encode())
            + _string(HASHES[hash_alg](message).digest()))


def _verify_raw(key: dict, sig_blob: bytes, data: bytes) -> dict:
    """Comprueba la firma SSH `sig_blob` de `data` con la llave `key`. Devuelve {flags, counter} (0 en las de fichero)."""
    r = _Reader(sig_blob)
    fmt = r.string().decode("ascii", "replace")
    if fmt != key["type"]:
        raise _Bad("algorithm")
    raw = r.string()
    flags = counter = 0
    if key["type"] in HARDWARE_TYPES:
        flags, counter = r.take(1)[0], r.u32()
        data = hashlib.sha256(key["application"]).digest() + bytes([flags]) + struct.pack(">I", counter) \
            + hashlib.sha256(data).digest()          # PROTOCOL.u2f: lo que firma el autenticador
    r.end()
    if key["type"] in (ED25519, SK_ED25519):
        ok = len(raw) == 64 and ed25519.verify(key["public"], data, raw)
    else:
        q = _Reader(raw)
        rr, ss = _mpint(q.string()), _mpint(q.string())
        q.end()
        ok = p256.verify(key["public"], data, rr, ss)
    if not ok:
        raise _Bad("signature")
    return {"flags": flags, "counter": counter}


def verify(signature, message: bytes, key_blob_b64: str, namespace: str = NAMESPACE,
           need_uv: bool = False) -> tuple[bool, str, dict]:
    """(vale, motivo si no, {flags, counter, hardware}) de una firma SSHSIG de `message` con la llave dada de alta
    (`key_blob_b64`, el base64 de su línea .pub). `need_uv`: en una llave FIDO2, exigir PIN o huella además del toque."""
    info: dict = {}
    try:
        raw = dearmor(signature)
        if raw is None:
            return False, "format", info
        try:
            key_blob = base64.b64decode(key_blob_b64, validate=True)
        except (ValueError, TypeError):
            return False, "key", info
        key = parse_blob(key_blob)
        r = _Reader(raw)
        if r.take(6) != MAGIC or r.u32() != VERSION:
            return False, "format", info
        if r.string() != key_blob:
            return False, "other key", info
        if r.string() != namespace.encode():
            return False, "namespace", info
        reserved = r.string()
        if reserved:            # revisión 0.1.2 (C6): OpenSSH verifica siempre sobre un «reserved» vacío
            return False, "reserved", info
        alg = r.string().decode("ascii", "replace")
        if alg not in HASHES:
            return False, "hash", info
        sig_blob = r.string()
        r.end()
        info = _verify_raw(key, sig_blob, signed_data(namespace, alg, message))
        info["hardware"] = key["type"] in HARDWARE_TYPES
        if info["hardware"] and not info["flags"] & FLAG_UP:
            return False, "no touch", info
        if info["hardware"] and need_uv and not info["flags"] & FLAG_UV:
            return False, "no pin", info
        return True, "", info
    except _Bad as e:
        return False, str(e), info
    except Exception:  # noqa: BLE001 - lo que entra aquí lo escribe quien quiere entrar: nada tumba al verificador
        return False, "error", info


def verify_any(signature, messages, key_blob_b64: str, namespace: str = NAMESPACE,
               need_uv: bool = False) -> tuple[bool, str, dict]:
    """Como `verify`, probando varias formas del mismo mensaje (con y sin salto de línea final: `echo` lo añade,
    `printf %s` no, y en Windows es \\r\\n). El desafío no tiene espacios al final, así que no hay ambigüedad."""
    why, info = "format", {}
    for m in messages:
        ok, why, info = verify(signature, m, key_blob_b64, namespace, need_uv)
        if ok or why not in ("signature",):
            return ok, why, info
    return False, why, info


# ── ssh-agent: pedirle la firma al agente de quien está conectado ────────────
AGENT_IDENTITIES, AGENT_IDENTITIES_ANSWER = 11, 12
AGENT_SIGN, AGENT_SIGN_RESPONSE = 13, 14
AGENT_MAX = 256 * 1024


def _agent_call(path: str, payload: bytes, timeout: float) -> bytes | None:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(struct.pack(">I", len(payload)) + payload)
            head = b""
            while len(head) < 4:
                chunk = s.recv(4 - len(head))
                if not chunk:
                    return None
                head += chunk
            n = struct.unpack(">I", head)[0]
            if not 1 <= n <= AGENT_MAX:
                return None
            body = b""
            while len(body) < n:
                chunk = s.recv(min(65536, n - len(body)))
                if not chunk:
                    return None
                body += chunk
            return body
    except (OSError, ValueError):
        return None


def agent_keys(path: str, timeout: float = 5.0) -> list[bytes]:
    """Los blobs de las llaves que ofrece el agente (vacío si no contesta)."""
    body = _agent_call(path, bytes([AGENT_IDENTITIES]), timeout)
    if not body or body[0] != AGENT_IDENTITIES_ANSWER:
        return []
    out = []
    try:
        r = _Reader(body[1:])
        for _ in range(min(r.u32(), 64)):
            out.append(r.string())
            r.string()                      # el comentario
    except _Bad:
        pass
    return out


def agent_sign(path: str, key_blob: bytes, message: bytes, namespace: str = NAMESPACE,
               timeout: float = 60.0) -> str | None:
    """Pide al agente que firme `message` con esa llave y devuelve la firma SSHSIG armada (la misma que daría
    `ssh-keygen -Y sign`), o None. Con una llave FIDO2 el agente espera a que la toquen: de ahí el plazo largo."""
    alg = "sha512"
    data = signed_data(namespace, alg, message)
    body = _agent_call(path, bytes([AGENT_SIGN]) + _string(key_blob) + _string(data) + struct.pack(">I", 0), timeout)
    if not body or body[0] != AGENT_SIGN_RESPONSE:
        return None
    try:
        r = _Reader(body[1:])
        sig_blob = r.string()
    except _Bad:
        return None
    blob = (MAGIC + struct.pack(">I", VERSION) + _string(key_blob) + _string(namespace.encode()) + _string(b"")
            + _string(alg.encode()) + _string(sig_blob))
    b64 = base64.b64encode(blob).decode()
    return "\n".join([BEGIN, *(b64[i:i + 70] for i in range(0, len(b64), 70)), END])
