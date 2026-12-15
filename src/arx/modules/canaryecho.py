"""Arx · canaryecho — el eco externo de los señuelos (0.1.2, idea A del análisis integral, anexo 06-§4.A).

Un señuelo local solo avisa si Arx VE el acceso (auditd o el atime). Un intruso que ciega a Arx (auditd parado,
`touch -a`, una copia del disco) se lo lleva sin ruido. El señuelo con eco lleva dentro una dirección que solo existe
para él (`https://<token>.<zona>`, `db-<token>.<zona>`…): cuando alguien prueba esa credencial desde su máquina, la
petición llega al relevo de la red de Arx (el Worker), que la sella para la caja de ESE canario; la autoridad (NAS) la
firma y la publica en `canary.json`; este host baja solo los cubos de sus canarios, abre lo suyo y abre un hallazgo
`canary_echo` con la historia. Diseño completo: DevelopDocs/coord/0.1.2-canarios-diseno.md.

  · Token = HMAC(canary.key, época|ranura) (128 bits): sin la llave no se adivina ni se enlaza con otro ni con el host.
    D1 solo ve tid = SHA-256(token) y una caja X25519 distinta por canario: ni el nodo, ni la IP, ni qué tokens son del
    mismo host. El fichero se escribe SOLO con el registro confirmado (si no, quien viera el token antes se quedaría con
    su eco).
  · La vuelta: sellada para la caja del canario (sealbox.seal_to, AAD atada a red, tid y hid) y firmada por la autoridad
    bajo la delegación de la maestra que ya existe para la red. Serial creciente, `hid` visto una vez, ventana de 8 días.
  · Nunca un falso crítico por el propio host (sus IP) ni por un escáner de secretos; nunca se reescribe un fichero real
    ni se planta donde una herramienta lo cargue sola.

Fail-open: sin red, sin zona o sin canal, los señuelos locales siguen igual. Del host solo salen el tid y la caja de
cada canario al registrarlo; nada del host.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request

from arx import __version__, config, consensus, jury, sealbox

ECHO_URL = "https://telemetry.adsyslabs.com"
REGISTER_PATH = "/canary/v1/register"
FEED_PATH = "/vaccines/canary.json"
SYNC_EVERY_S = 900               # como el canal de los señuelos: el eco llega en ≈ 10-25 min (relevo → NAS → aquí)
RENEW_EVERY_S = 7 * 86400        # el Worker guarda cada registro 400 días; se renueva cada semana
RETIRED_KEEP_S = 365 * 86400     # un cebo rotado sigue avisando un año: lo robado antes se usa meses después
HIT_MAX_AGE_S = 8 * 86400        # el relevo guarda 7 días; un eco más viejo es una repetición
SEEN_MAX = 4096
SEEN_KEEP_S = 30 * 86400
ECHO_LIVE_S = 3 * 86400          # el hallazgo sigue en el barrido 3 días tras su último eco
HITS_MAX = 200
MAX_LIVE = 16                    # cebos de eco vivos por host (el registro del Worker admite 64 altas por prefijo y día)
MAX_TRACKED = 64                 # vivos + retirados que se siguen mirando
REG_BATCH = 32
SELF_LOCAL_WINDOW_S = 6 * 3600   # un eco del propio host con una lectura local cerca: ya se avisó
DNS_ABSORB_S = 300               # un eco DNS a ±5 min de uno HTTP del mismo cebo es el mismo uso
TIMEOUT_S = 20
MAX_RESPONSE = 4 * 1024 * 1024
CLOCK_SKEW_S = consensus.CLOCK_SKEW_S
SEALED_MAX = 2048                # un eco sellado (base64) nunca pasa de esto
TOKEN_RE = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_LABEL_RE = re.compile(r"(?:([a-z0-9]{1,8})-)?([0-9a-f]{32})")
_ZONE_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
KINDS = ("s3", "env", "kube", "npm", "git")
# (subdirectorio a crear si falta, nombre del fichero): nada que una herramienta cargue sola (diseño §10)
FILES = {"s3": (".aws", "credentials.bak"), "env": ("", ".env.production"), "kube": (".kube", "config.bak"),
         "npm": ("", ".npmrc.bak"), "git": ("", ".git-credentials.bak")}
SCANNER_RE = re.compile(r"trufflehog|gitleaks|ggshield|gitguardian|detect-secrets|noseyparker|nosey parker|"
                        r"kingfisher|secret-?scan", re.I)
_lock = threading.Lock()
_running = threading.Event()


# ── tokens (vectores compartidos con el Worker: tests/vectors/canary.json) ───
def token_for(key: bytes, epoch: int, slot: int) -> str:
    """El token de la ranura `slot` de la época `epoch`: 32 hex (128 bits) de HMAC-SHA256 con la llave del host."""
    if type(epoch) is not int or type(slot) is not int or epoch < 0 or slot < 0:
        raise ValueError("epoch and slot are non-negative integers")
    return hmac.new(key, f"arx-canary-token-v1|{epoch}|{slot}".encode(), hashlib.sha256).digest()[:16].hex()


def tid_for(token: str) -> str:
    """Lo que guarda el Worker: SHA-256 del token. Una fuga de D1 no deja disparar ecos ni enlazar tokens."""
    return hashlib.sha256(b"arx-canary-id-v1|" + token.encode("ascii")).hexdigest()


def box_secret(key: bytes, token: str) -> bytes:
    """La secreta X25519 de la caja de ESTE canario (una por canario: D1 no agrupa los de un host por su caja)."""
    return hmac.new(key, b"arx-canary-box-v1|" + token.encode("ascii"), hashlib.sha256).digest()


def box_public(key: bytes, token: str) -> str:
    return sealbox.x25519(box_secret(key, token), sealbox.BASE).hex()


def _cred(key: bytes, token: str, field: str, n: int, alphabet: str) -> str:
    """Material falso determinista para un campo del cebo: sin marca y sin relación visible con el token."""
    stream = sealbox.hkdf(hmac.new(key, f"arx-canary-cred-v1|{token}|{field}".encode(), hashlib.sha256).digest(),
                          b"", b"arx-canary-cred-v1", 4 * n)
    # rechazo por módulo: sin sesgo hacia las primeras letras del alfabeto
    limit = 256 - 256 % len(alphabet)
    out = [alphabet[b % len(alphabet)] for b in stream if b < limit]
    if len(out) < n:   # improbable: se amplía con otro bloque
        out += list(_cred(key, token + "+", field, n, alphabet))
    return "".join(out[:n])


_HEXDIGITS = "0123456789abcdef"
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_B64URL = _ALNUM + "-_"


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def hostname(kind: str, token: str, zone: str) -> str:
    """El nombre que lleva el cebo. El Kubernetes, en mayúsculas como un endpoint gestionado (DNS no distingue)."""
    if kind == "kube":
        return f"{token.upper()}.{zone}"
    prefix = {"s3": "", "env": "db-", "npm": "npm-", "git": "git-"}[kind]
    return f"{prefix}{token}.{zone}"


def content(kind: str, key: bytes, token: str, zone: str) -> str:
    """El contenido del cebo de eco: verosímil, inerte y sin ninguna marca de Arx (diseño §10)."""
    host = hostname(kind, token, zone)
    if kind == "s3":   # R2/MinIO: el endpoint es parte de la credencial (con una AKIA, la probarían contra AWS)
        return ("[backup]\n"
                f"aws_access_key_id = {_cred(key, token, 'akid', 32, _HEXDIGITS)}\n"
                f"aws_secret_access_key = {_cred(key, token, 'secret', 64, _HEXDIGITS)}\n"
                f"endpoint_url = https://{host}\n"
                "region = auto\n")
    if kind == "env":
        return ("NODE_ENV=production\n"
                f"DATABASE_URL=postgres://app:{_cred(key, token, 'dbpw', 24, _ALNUM)}@{host}:5432/app?sslmode=require\n"
                f"SEARCH_URL=https://elastic:{_cred(key, token, 'espw', 20, _ALNUM)}@{host}\n"
                f"SECRET_KEY_BASE={_cred(key, token, 'skb', 64, _HEXDIGITS)}\n")
    if kind == "kube":
        jwt = ".".join((_b64url({"alg": "RS256", "kid": _cred(key, token, 'kid', 43, _B64URL)}),
                        _b64url({"iss": "kubernetes/serviceaccount",
                                 "kubernetes.io/serviceaccount/namespace": "kube-system",
                                 "kubernetes.io/serviceaccount/service-account.name": "deploy-admin",
                                 "sub": "system:serviceaccount:kube-system:deploy-admin"}),
                        _cred(key, token, 'jwtsig', 342, _B64URL)))
        return ("apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n"
                f"    server: https://{host}\n  name: prod\n"
                "contexts:\n- context:\n    cluster: prod\n    user: deploy-admin\n  name: prod\n"
                "current-context: prod\npreferences: {}\nusers:\n- name: deploy-admin\n  user:\n"
                f"    token: {jwt}\n")
    if kind == "npm":
        return (f"@internal:registry=https://{host}/\n"
                f"//{host}/:_authToken=npm_{_cred(key, token, 'npm', 36, _ALNUM)}\n"
                "always-auth=true\n")
    if kind == "git":
        return f"https://deploy-bot:glpat-{_cred(key, token, 'glpat', 20, _B64URL)}@{host}\n"
    raise ValueError(f"unknown echo canary kind: {kind}")


def valid_zone(zone) -> bool:
    """Un nombre DNS de verdad, en minúsculas, de al menos dos etiquetas, sin IP ni comodines."""
    if not isinstance(zone, str) or not 3 <= len(zone) <= 100 or zone != zone.lower():
        return False
    labels = zone.split(".")
    if len(labels) < 2 or not all(_ZONE_LABEL.fullmatch(lb) for lb in labels) or labels[-1].isdigit():
        return False
    return True


def parse_label(host: str, zone: str) -> str | None:
    """El token de un nombre `[prefijo-]<32 hex>.<zona>` (lo que hace el Worker y el sondeo DNS de la autoridad)."""
    if not isinstance(host, str) or not valid_zone(zone):
        return None
    h = host.strip().rstrip(".").lower()
    if not h.endswith("." + zone):
        return None
    label = h[:-len(zone) - 1]
    m = _LABEL_RE.fullmatch(label)
    return m.group(2) if m else None


def echo_aad(net: str, tid: str, hid: str) -> bytes:
    return consensus.canonical({"ctx": "arx-canary-echo-v1", "net": net, "tid": tid, "hid": hid})


def open_echo(sealed_b64: str, key: bytes, token: str, net: str, tid: str, hid: str) -> dict | None:
    """El claro de un eco si abre con la caja de este canario y su contenido es el de su entrada; si no, None."""
    if not isinstance(sealed_b64, str) or len(sealed_b64) > SEALED_MAX:
        return None
    try:
        blob = base64.b64decode(sealed_b64, validate=True)
        plain = json.loads(sealbox.open_from(box_secret(key, token), blob, echo_aad(net, tid, hid)))
    except (ValueError, TypeError):
        return None
    if not isinstance(plain, dict) or plain.get("ctx") != "arx-canary-echo-v1" or plain.get("v") != 1 \
            or plain.get("net") != net or plain.get("tid") != tid or plain.get("hid") != hid \
            or type(plain.get("at")) is not int or plain.get("via") not in ("http", "dns"):
        return None
    return plain


# ── configuración y estado ───────────────────────────────────────────────────
def settings(cfg: dict | None) -> dict:
    c = (cfg or {}).get("canaries") if isinstance((cfg or {}).get("canaries"), dict) else {}
    n = (cfg or {}).get("network") if isinstance((cfg or {}).get("network"), dict) else {}
    net = n.get("net") if n.get("net") in jury.NETS else "prod"
    zone = c.get("echo_zone") if valid_zone(c.get("echo_zone")) else None   # un laboratorio; si no, la del índice
    url = str(c.get("echo_url") or ECHO_URL).rstrip("/")
    return {"enabled": c.get("echo", True) is not False and (cfg or {}).get("vaccines_enabled") is not False,
            "url": url, "zone": zone, "net": net}


def _path():
    return config.state_dir() / "canary_echo.json"


def _key_path():
    return config.state_dir() / "canary.key"


def load() -> dict:
    st = config.read_json(_path(), {})
    return st if isinstance(st, dict) else {}


def _save(st: dict) -> None:
    config.write_json(_path(), st)   # estricta: lo visto (hid) es la antirrepetición


def _machine() -> str:
    """Huella de /etc/machine-id: si cambia, esto es un clon con el estado dentro (compartiría tokens y ecos)."""
    try:
        with open("/etc/machine-id", "rb") as f:
            return hashlib.sha256(f.read().strip()).hexdigest()[:16]
    except OSError:
        return ""


def key(create: bool = True) -> bytes | None:
    """La llave de los canarios (32 bytes, 0600). Distinta de node.key: la identidad del nodo nunca toca a los cebos."""
    path = _key_path()
    try:
        with open(path, encoding="ascii") as f:
            raw = bytes.fromhex(f.read().strip())
        if len(raw) == 32:
            return raw
    except (FileNotFoundError, ValueError):
        pass
    if not create:
        return None
    secret = os.urandom(32)
    tmp = path.with_name(f".canary.key.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex() + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return secret


# ── transporte ───────────────────────────────────────────────────────────────
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _url_ok(url: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
    except ValueError:
        return False
    if u.username is not None or u.password is not None or not host:
        return False
    return u.scheme == "https" or (u.scheme == "http" and host == "127.0.0.1")


def _http(url: str, body: dict | None = None) -> tuple[int, bytes]:
    if not _url_ok(url):
        raise ValueError("the echo URL must be https")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"})
    try:
        with _OPENER.open(req, timeout=TIMEOUT_S) as r:   # URL de la configuración (https); sin redirecciones
            raw, status = r.read(MAX_RESPONSE + 1), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(65536), e.code
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    return status, raw


def _post(url: str, body: dict) -> tuple[int, dict]:
    status, raw = _http(url, body)
    try:
        out = json.loads(raw or b"{}")
    except ValueError:
        out = {}
    return status, out if isinstance(out, dict) else {}


def _get(url: str) -> bytes:
    status, raw = _http(url)
    if status != 200:
        raise OSError(f"HTTP {status}")
    return raw
