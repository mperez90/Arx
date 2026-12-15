"""Arx · tpmseal — un secreto que solo abre ESTA máquina (TPM2), con degradación limpia; y lo que no se puede volver atrás.

Pista canarios (R5): una copia del disco o un respaldo de /var/lib/arx se llevaba en claro la llave de los canarios.
Donde hay TPM2 (systemd ≥ 251: `systemd-creds has-tpm2`) y somos root, el secreto se cifra con una llave que vive en el
TPM de esta máquina (`systemd-creds encrypt --with-key=tpm2 --name=<nombre>`): el sobre copiado a otra máquina no abre, y
el nombre va atado dentro (un credencial no se hace pasar por otro).

0.1.2 · lim-confianza (revisión de L3, «reiniciar el gate»): el superconjunto de esta pista.
  · `seal(name, data, pcrs="7")`: el sobre además atado a los PCR (el estado de arranque medido: Secure Boot y sus
    llaves con el 7): con otro arranque (otro núcleo sin firmar, otra cadena) no abre;
  · `NVCounter`: un contador MONOTÓNICO en la NVRAM del TPM (TPM2_NV_DefineSpace/Increment/Read por /dev/tpmrm0, en
    Python puro: sin tpm2-tools). Solo sube; ni root ni un disco restaurado lo bajan;
  · `state_seal(name, obj)` / `state_open(name, obj)`: un estado (el del gate) con un MAC cuya llave está sellada al TPM
    (y a los PCR) y el valor del contador dentro. Un fichero de estado restaurado de una copia anterior (para volver a
    poner a cero las esperas o los contadores) no casa con el contador; uno reescrito, no casa con el MAC.

Degradación (nunca un fallo): sin TPM, sin systemd-creds o sin root, `seal` devuelve el secreto dentro de un sobre «plain»
(un fichero 0600 de root: protegido de los usuarios, no de una copia del disco) y el estado va sin MAC de TPM (lo dice
`status()` y lo enseña arx doctor). Contra root VIVO en la máquina, con el núcleo sano, no hay hardware que valga: puede
pedirle al TPM lo mismo que Arx; esto cierra lo que sale del disco y lo que se hace con la máquina apagada o reiniciada
(un estado de antes, otro núcleo).

API compartida: available(), seal(name, data[, pcrs]), unseal(name, blob). Solo la biblioteca estándar.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import threading

HEADER = b"arx-sealed-v1"
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_PCRS = re.compile(r"[0-9]{1,2}(\+[0-9]{1,2}){0,7}")
_state: dict = {"available": None}
TIMEOUT_S = 30
DEFAULT_PCRS = "7"


def _creds() -> str | None:
    return os.environ.get("ARX_SYSTEMD_CREDS") or shutil.which("systemd-creds")   # la variable, solo para pruebas


def available() -> bool:
    """¿Hay TPM2 utilizable por systemd-creds aquí (y somos root)? Se mira una vez por proceso."""
    if _state["available"] is None:
        ok = False
        tool = _creds()
        if tool and (os.geteuid() == 0 or os.environ.get("ARX_SYSTEMD_CREDS")):
            try:
                ok = subprocess.run([tool, "has-tpm2", "--quiet"], capture_output=True,
                                    timeout=TIMEOUT_S).returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
            if not ok and any(os.path.exists(d) for d in DEVICES):
                # «partial» (un TPM sin registro de eventos del firmware: muchas VM, swtpm): se prueba de verdad
                ok = _probe(tool)
        _state["available"] = ok
    return _state["available"]


def _probe(tool: str) -> bool:
    try:
        r = subprocess.run([tool, "encrypt", "--with-key=tpm2", "--name=arx-probe", "-", "-"], input=b"arx",
                           capture_output=True, timeout=TIMEOUT_S)
        if r.returncode != 0 or not r.stdout:
            return False
        d = subprocess.run([tool, "decrypt", "--name=arx-probe", "-", "-"], input=r.stdout, capture_output=True,
                           timeout=TIMEOUT_S)
        return d.returncode == 0 and d.stdout == b"arx"
    except (OSError, subprocess.SubprocessError):
        return False


def seal(name: str, data: bytes, pcrs: str | None = None) -> bytes:
    """El sobre de `data` atado a `name` (y, con `pcrs`, al estado de arranque medido): con TPM2, el de systemd-creds;
    sin él, «plain» (degradación limpia)."""
    if not _NAME.fullmatch(name):
        raise ValueError("bad credential name")
    if pcrs is not None and not _PCRS.fullmatch(pcrs):
        raise ValueError("bad pcr list")
    tool = _creds()
    if available() and tool:
        cmd = [tool, "encrypt", "--with-key=tpm2", f"--name={name}"]
        if pcrs:
            cmd.append(f"--tpm2-pcrs={pcrs}")
        try:
            r = subprocess.run(cmd + ["-", "-"], input=data, capture_output=True, timeout=TIMEOUT_S)
            if r.returncode == 0 and r.stdout:
                return HEADER + b" tpm2\n" + r.stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return HEADER + b" plain\n" + data.hex().encode("ascii")


def sealed_kind(blob: bytes) -> str | None:
    """«tpm2», «plain» o None (no es un sobre)."""
    head = bytes(blob).partition(b"\n")[0].split()
    return head[1].decode("ascii", "replace") if len(head) == 2 and head[0] == HEADER else None


def unseal(name: str, blob: bytes) -> bytes:
    """El secreto; ValueError si no abre (otra máquina u otro TPM, otro arranque medido, otro nombre, sobre roto, sin
    systemd-creds)."""
    head, _, body = bytes(blob).partition(b"\n")
    parts = head.split()
    if len(parts) != 2 or parts[0] != HEADER or not _NAME.fullmatch(name):
        raise ValueError("not a sealed blob")
    if parts[1] == b"plain":
        try:
            return bytes.fromhex(body.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            raise ValueError("broken plain blob") from None
    if parts[1] != b"tpm2" or not _creds():
        raise ValueError("cannot open a TPM2 blob here")
    try:
        r = subprocess.run([_creds(), "decrypt", f"--name={name}", "-", "-"], input=body, capture_output=True,
                           timeout=TIMEOUT_S)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("systemd-creds failed") from None
    if r.returncode != 0:
        raise ValueError("the TPM2 blob does not open on this machine")
    return r.stdout


# ── el contador monotónico en la NVRAM del TPM (TPM 2.0, parte 3), en Python puro ──────────────────────────────────
TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002
TPM_RH_OWNER = 0x40000001
TPM_RS_PW = 0x40000009
TPM_ALG_SHA256 = 0x000B
CC_NV_DEFINE = 0x0000012A
CC_NV_INCREMENT = 0x00000134
CC_NV_READ = 0x0000014E
CC_NV_READPUBLIC = 0x00000169
RC_NV_UNINITIALIZED = 0x014A
# TPMA_NV: OWNERWRITE | AUTHWRITE | TPM_NT_COUNTER (1 << 4) | OWNERREAD | AUTHREAD | NO_DA
NV_COUNTER_ATTRS = 0x00000002 | 0x00000004 | 0x00000010 | 0x00020000 | 0x00040000 | 0x02000000
NV_INDEX = 0x01005258           # rango del propietario (0x01000000-0x013FFFFF); 5258 = «RX»
DEVICES = ("/dev/tpmrm0", "/dev/tpm0")


class TPMError(Exception):
    def __init__(self, rc: int, what: str = ""):
        super().__init__(f"TPM rc=0x{rc:x} {what}".strip())
        self.rc = rc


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
