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
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from arx import __version__, config, consensus, jury, sealbox
from arx.i18n import tr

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
REG_BATCH = 16                   # lo que admite el Worker por petición (dos consultas por canario: 50 por invocación)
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
    # completa en un temporal y enlazada en su sitio solo si no hay otra (link falla si existe): dos procesos que la
    # crean a la vez acaban con la MISMA llave (con replace, la segunda pisaría a la primera y las cajas ya registradas
    # con la primera no abrirían nunca sus ecos)
    secret = os.urandom(32)
    tmp = path.with_name(f".canary.key.{os.getpid()}.{threading.get_ident()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(secret.hex() + "\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass   # otra la creó antes: vale la suya
        else:
            return secret
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    got = key(create=False)
    if got is None:
        raise OSError("canary.key unreadable")
    return got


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
        try:
            raw, status = e.read(65536), e.code
        finally:
            e.close()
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


# ── plantar sin romper nada del dueño (diseño §10) ───────────────────────────
def target_path(home: str, kind: str) -> str:
    sub, name = FILES[kind]
    return os.path.join(home, sub, name) if sub else os.path.join(home, name)


def _stat_record(st: os.stat_result) -> dict:
    return {"inode": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns, "atime_ns": st.st_atime_ns,
            "ctime_ns": st.st_ctime_ns}


def write_decoy(home: str, kind: str, data: str) -> dict | None:
    """Crea el cebo de eco en `home` como su dueño (0600) sin seguir el enlace de nadie (safepath), sin tocar nada que
    exista y creando `~/.aws` o `~/.kube` solo si faltan (0700, del dueño). El registro de stat, o None si el sitio no
    vale (ya hay algo con ese nombre, un enlace, un directorio ajeno o con permisos de más)."""
    from arx.modules import safepath
    sub, name = FILES[kind]
    hfd = safepath.open_dir(home)
    if hfd is None:
        return None
    fds = [hfd]
    try:
        hst = os.fstat(hfd)
        owner = (hst.st_uid, hst.st_gid)
        dfd = hfd
        if sub:
            made = False
            try:
                os.mkdir(sub, 0o700, dir_fd=hfd)
                made = True
            except FileExistsError:
                pass
            dfd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | safepath.NOFOLLOW, dir_fd=hfd)
            fds.append(dfd)
            dst = os.fstat(dfd)
            if made:
                os.fchown(dfd, *owner)
                os.fchmod(dfd, 0o700)
            elif dst.st_uid not in (owner[0], 0) or dst.st_mode & 0o022:
                return None   # un ~/.aws de otro, o escribible por otros: ahí no
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | safepath.NOFOLLOW, 0o600,
                     dir_fd=dfd)
        try:
            raw = data.encode()
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fchown(fd, *owner)
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            return _stat_record(os.fstat(fd))
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        for f in reversed(fds):
            os.close(f)


def _intact(c: dict) -> bool:
    """¿Sigue el cebo siendo el que plantó Arx? Solo entonces se borra (rotar, retirar): nunca algo que alguien cambió."""
    from arx.modules import safepath
    got = safepath.read_regular(c["path"], 1 << 20)
    if not got:
        return False
    data, st = got
    return hashlib.sha256(data).hexdigest() == c.get("sha256") and st.st_ino == c.get("inode")


def _remove_decoy(c: dict) -> bool:
    from arx.modules import safepath
    try:
        st = os.stat(c["path"], follow_symlinks=False)
    except OSError:
        return False
    return _intact(c) and safepath.unlink(c["path"], expect=(st.st_dev, st.st_ino))


# ── el plan: cebos de eco pendientes de registro ─────────────────────────────
def _canaries():
    from arx.modules import canaries
    return canaries


def _live(cs: dict) -> list[dict]:
    return [c for c in cs.get("canaries", []) if isinstance(c, dict) and isinstance(c.get("echo"), dict)]


def plan(locations: list[str], now: float | None = None) -> list[dict]:
    """Un cebo de eco por sitio (en turno de tipo), pendiente hasta que el Worker confirme su registro: el fichero no
    se escribe antes (si alguien viera el token sin registrar, podría registrarlo él y quedarse con el eco)."""
    now = time.time() if now is None else now
    with config.locked(_canaries().LOCK):
        k = key()
        st = load()
        cs = _canaries()._load()
        busy = {c.get("home") for c in _live(cs)} | {p.get("home") for p in st.get("pending") or []}
        count = len(_live(cs)) + len(st.get("pending") or [])
        epoch, slot = int(st.get("epoch") or 0), int(st.get("next_slot") or 0)
        added = []
        for loc in locations:
            home = os.path.abspath(loc)
            if count >= MAX_LIVE or home in busy or not os.path.isdir(home):
                continue
            kind = KINDS[slot % len(KINDS)]
            token = token_for(k, epoch, slot)
            slot += 1
            path = target_path(home, kind)
            if os.path.lexists(path):
                continue   # ya hay algo con ese nombre: nunca se toca
            p = {"home": home, "path": path, "kind": kind, "epoch": epoch, "slot": slot - 1, "token": token,
                 "tid": tid_for(token), "box": box_public(k, token), "at": now}
            st.setdefault("pending", []).append(p)
            busy.add(home)
            count += 1
            added.append(p)
        st["epoch"], st["next_slot"] = epoch, slot
        st.setdefault("machine", _machine())
        _save(st)
    return added


# ── el canal: índice firmado y páginas ───────────────────────────────────────
def _index_ok(doc: dict) -> bool:
    b, pages = doc.get("buckets"), doc.get("pages")
    return type(b) is int and b in jury.BUCKETS and isinstance(pages, list) and len(pages) == b \
        and all(isinstance(h, str) and _HEX64.fullmatch(h) for h in pages)


def open_index(raw: bytes, s: dict, master: str, now: float, st: dict) -> tuple[dict | None, str]:
    """El índice si la cadena es buena (maestra → llave «red» → índice), no es del futuro ni más viejo que el último."""
    from arx.modules import vaccines
    try:
        outer = json.loads(raw)
    except ValueError:
        return None, "json"
    if not isinstance(outer, dict):
        return None, "json"
    vst = vaccines._load()
    probe = {"network_revoked": vst.get("network_revoked") or [],
             "network_delegation_serial": st.get("delegation_serial", 0)}
    d, why = vaccines._delegated(outer, master, probe, datetime.fromtimestamp(now, timezone.utc),
                                 "network-delegation", "network_key", "network_revoked", "network_delegation_serial",
                                 vaccines.NETWORK_MAX_DELEGATION_DAYS, tr("network key revoked by ASL"))
    if not d or d.get("net") != s["net"]:
        return None, why or tr("invalid delegation signature")
    doc = consensus.unseal(outer.get("canary") or {}, d["network_key"])
    if not doc or doc.get("ctx") != "arx-canary-feed-v1" or doc.get("kind") != "canary-feed" \
            or doc.get("net") != s["net"] or type(doc.get("serial")) is not int or not _index_ok(doc):
        return None, tr("invalid signature: discarded unopened")
    issued = consensus._parse(doc.get("issued"))
    if issued is None or issued.timestamp() > now + CLOCK_SKEW_S:
        return None, tr("invalid signature: discarded unopened")
    if doc["serial"] < int(st.get("feed_serial") or 0):
        return None, tr("package older than the one applied: possible replay attack")
    return {**doc, "_delegation_serial": d["serial"], "_issued": issued.timestamp(),
            "zone": doc.get("zone") if valid_zone(doc.get("zone")) else None}, ""


def page_url(s: dict, b: int) -> str:
    return f"{s['url']}/vaccines/canary-{b + 1}.json"


def open_pages(doc: dict, tids: set[str], s: dict, fetch) -> tuple[list | None, str]:
    """Las entradas de los cubos de `tids` (cada página bajada una vez y cotejada con el índice). Nada a medias."""
    n = doc["buckets"]
    out = []
    for b in sorted({jury.bucket(t, n) for t in tids}):
        try:
            raw = fetch(page_url(s, b))
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            return None, f"page {b + 1} unavailable"
        if not isinstance(raw, (bytes, bytearray)) or hashlib.sha256(raw).hexdigest() != doc["pages"][b]:
            return None, f"page {b + 1} does not match its index"
        try:
            page = json.loads(raw)
        except ValueError:
            page = None
        if not isinstance(page, dict) or page.get("ctx") != "arx-canary-page-v1" or page.get("net") != s["net"] \
                or page.get("serial") != doc["serial"] or page.get("bucket") != b or page.get("buckets") != n \
                or not isinstance(page.get("echoes"), list):
            return None, f"page {b + 1} does not match its index"
        out += [e for e in page["echoes"] if isinstance(e, dict) and e.get("tid") in tids]
    return out, ""


# ── lo que llega: abrir, deduplicar, clasificar ──────────────────────────────
_CLIENTS = {"scanner", "aws", "kubectl", "npm", "git", "http", "browser", "other", "none", "dns"}


def _printable(v, n: int) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(v))[:n]


def _clean(plain: dict) -> dict:
    """Solo los campos conocidos, con su forma: lo que llega lo escribió el Worker, pero se trata como dato hostil."""
    from arx.modules import selfnet
    out = {"at": plain["at"], "via": plain["via"]}
    if type(plain.get("asn")) is int and 0 <= plain["asn"] < 2 ** 32:
        out["asn"] = plain["asn"]
    if isinstance(plain.get("asorg"), str):
        out["asorg"] = _printable(plain["asorg"], 64)
    if isinstance(plain.get("country"), str) and re.fullmatch(r"[A-Z0-9]{2}", plain["country"]):
        out["country"] = plain["country"]
    ip = selfnet.canon(plain.get("ip")) if isinstance(plain.get("ip"), str) else None
    if ip:
        out["ip"] = ip
    out["client"] = plain.get("client") if plain.get("client") in _CLIENTS else "other"
    if isinstance(plain.get("ua"), str):
        out["ua"] = _printable(plain["ua"], 100)
    for f, rx in (("method", r"[A-Z]{1,10}"), ("qtype", r"[A-Z0-9]{1,10}"), ("colo", r"[A-Z]{3,4}")):
        if isinstance(plain.get(f), str) and re.fullmatch(rx, plain[f]):
            out[f] = plain[f]
    return out


def origin_of(hit: dict, own_ips: set[str]) -> str:
    """De dónde vino, por reglas deterministas (diseño §9): el propio host, un escáner de secretos, solo DNS o fuera."""
    if hit.get("ip") and hit["ip"] in own_ips:
        return "self"
    if hit.get("client") == "scanner" or SCANNER_RE.search(hit.get("ua") or ""):
        return "scanner"
    if hit.get("via") == "dns":
        return "dns"
    return "outside"


def _own_ips(st: dict) -> set[str]:
    from arx.modules import recon
    ips = set()
    try:
        ips |= set(recon.local_ips())
    except Exception:  # noqa: BLE001 - sin poder leerlas, solo las de salida aprendidas
        pass
    ips |= {e.get("ip") for e in st.get("egress") or [] if isinstance(e, dict) and e.get("ip")}
    return ips


def _tracked(st: dict, cs: dict, now: float) -> dict[str, dict]:
    """tid → registro, de lo que este host mira en el canal: los cebos vivos y los retirados que aún avisan."""
    out = {}
    for c in _live(cs):
        e = c["echo"]
        out[e["tid"]] = {"token": c["token"], "path": c["path"], "kind": e.get("kind"),
                         "planted_at": c.get("planted_at"), "local": c.get("local") or []}
    for r in st.get("retired") or []:
        if isinstance(r, dict) and now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S and r.get("tid") not in out:
            out[r["tid"]] = {"token": r["token"], "path": r.get("path"), "kind": r.get("kind"),
                             "planted_at": r.get("planted_at"), "local": r.get("local") or [], "retired": True}
    return out


def process(entries: list, tracked: dict, k: bytes, net: str, issued: float, now: float, st: dict) -> list[dict]:
    """Los ecos nuevos de este host: cada `hid` una vez, solo lo que abre su caja, y dentro de la ventana de 8 días."""
    seen = st.setdefault("seen", {})
    own = _own_ips(st)
    new = []
    for e in entries:
        tid, hid = e.get("tid"), e.get("hid")
        if not (isinstance(tid, str) and _HEX64.fullmatch(tid) and isinstance(hid, str) and TOKEN_RE.fullmatch(hid)):
            continue
        if hid in seen or tid not in tracked:
            continue
        seen[hid] = now
        plain = open_echo(e.get("sealed"), k, tracked[tid]["token"], net, tid, hid)
        if plain is None:
            st["rejected"] = int(st.get("rejected") or 0) + 1   # un sobre para un tid nuestro que no abre: se cuenta
            continue
        if plain["at"] < now - HIT_MAX_AGE_S or plain["at"] > issued + CLOCK_SKEW_S:
            continue
        hit = {"tid": tid, "hid": hid, "rx": now, "path": tracked[tid].get("path"), **_clean(plain)}
        hit["origin"] = origin_of(hit, own)
        new.append(hit)
    if len(seen) > SEEN_MAX or any(now - float(v) > SEEN_KEEP_S for v in seen.values()):
        keep = sorted(((v, h) for h, v in seen.items() if now - float(v) <= SEEN_KEEP_S), reverse=True)[:SEEN_MAX]
        st["seen"] = {h: v for v, h in keep}
    hits = (st.get("hits") or []) + new
    st["hits"] = [h for h in hits if now - float(h.get("rx") or 0) <= SEEN_KEEP_S][-HITS_MAX:]
    return new


# ── un ciclo ─────────────────────────────────────────────────────────────────
def _zone(s: dict, st: dict) -> str | None:
    return s["zone"] or (st.get("zone") if valid_zone(st.get("zone")) else None)


def _register(s: dict, items: list[dict], post, st: dict, now: float) -> dict[str, str]:
    """{tid: estado} de lo registrado (ok, conflict, quota) en lotes de REG_BATCH; lo que no llegó, sin estado."""
    out: dict[str, str] = {}
    for i in range(0, len(items), REG_BATCH):
        batch = [{"tid": it["tid"], "box": it["box"]} for it in items[i:i + REG_BATCH]]
        try:
            status, resp = (post or _post)(s["url"] + REGISTER_PATH,
                                           {"ctx": "arx-canary-reg-v1", "net": s["net"], "items": batch})
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            break
        if status != 200 or not isinstance(resp.get("items"), list):
            break
        for r in resp["items"]:
            if isinstance(r, dict) and r.get("status") in ("ok", "conflict", "quota") \
                    and r.get("tid") in {b["tid"] for b in batch}:
                out[r["tid"]] = r["status"]
        from arx.modules import selfnet
        you = selfnet.canon(resp.get("you")) if isinstance(resp.get("you"), str) else None
        if you:   # la IP de salida de este host: lo que dispare desde aquí mismo se reconoce como propio
            eg = [e for e in st.get("egress") or [] if isinstance(e, dict) and e.get("ip") != you]
            st["egress"] = (eg + [{"ip": you, "at": now}])[-8:]
    return out


def _reset_for_clone(st: dict, cs: dict) -> None:
    """Un clon con el estado dentro compartiría tokens y ecos con el original: sus cebos de eco se retiran (los que
    siguen intactos, del disco), llave nueva y se vuelven a plantar en los mismos sitios."""
    homes = []
    keep = []
    for c in cs.get("canaries", []):
        if isinstance(c, dict) and isinstance(c.get("echo"), dict):
            _remove_decoy(c)
            homes.append(c.get("home"))
            continue
        keep.append(c)
    cs["canaries"] = keep
    homes += [p.get("home") for p in st.get("pending") or [] if p.get("home")]
    try:
        os.unlink(_key_path())
    except OSError:
        pass
    for f in ("pending", "retired", "seen", "hits", "hijacked"):
        st.pop(f, None)
    st["epoch"], st["next_slot"], st["machine"] = int(st.get("epoch") or 0) + 1, 0, _machine()
    st["replant"] = sorted({h for h in homes if h})


def sync(cfg: dict | None = None, post=None, fetch=None, now: float | None = None, master: str | None = None) -> dict:
    """Un ciclo: el índice (y la zona), registrar lo pendiente y renovar, escribir los cebos confirmados, y abrir los
    ecos que lleguen. Nunca lanza por la red: sin canal, lo local sigue igual."""
    from arx.modules import vaccines
    cfg = cfg if cfg is not None else config.load_config()
    s = settings(cfg)
    now = time.time() if now is None else now
    out = {"ok": False, "registered": 0, "planted": 0, "echoes": 0, "why": []}
    if not s["enabled"]:
        out["why"].append("disabled (canaries.echo)")
        return out
    canaries = _canaries()
    with config.locked(_canaries().LOCK):
        st = load()
        cs = canaries._load()
        mach = _machine()
        if st.get("machine") and mach and st["machine"] != mach:
            _reset_for_clone(st, cs)
            canaries._save(cs)
            _save(st)
        tracked = _tracked(st, cs, now)
        st["last_sync"] = now
        _save(st)
    if not tracked and not st.get("pending") and not st.get("replant"):
        out["ok"] = True
        return out
    if st.get("replant"):
        plan(st["replant"], now)
        with config.locked(_canaries().LOCK):
            st = load()
            st.pop("replant", None)
            _save(st)
    k = key()
    fetch = fetch or _get
    lab_master = vaccines.network_settings(cfg)["lab_master"]
    master = (lab_master or vaccines.ASL_PUBKEY) if master is None else master
    doc = None
    try:
        raw = fetch(s["url"] + FEED_PATH)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        raw = None
        out["why"].append("echo channel unavailable")
    if raw is not None:
        doc, why = open_index(raw, s, master, now, st)
        if doc is None:
            out["why"].append(why)
            from arx.modules import response
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("canary echo channel rejected: {why}", why=why)})
    with config.locked(_canaries().LOCK):
        st = load()
        cs = canaries._load()
        if doc:
            st["feed_serial"], st["delegation_serial"] = doc["serial"], doc["_delegation_serial"]
            if doc["zone"]:
                st["zone"] = doc["zone"]
            _save(st)   # antes de la red: el serial visto es la antirrepetición del índice
        zone = _zone(s, st)
        # 1) registrar lo pendiente (si ya hay zona) y renovar lo vivo y lo retirado
        pending = [p for p in st.get("pending") or [] if isinstance(p, dict)] if zone else []
        renew = [{"tid": c["echo"]["tid"], "box": c["echo"]["box"]} for c in _live(cs)
                 if now - float(c["echo"].get("registered_at") or 0) >= RENEW_EVERY_S]
        renew += [{"tid": r["tid"], "box": r["box"]} for r in st.get("retired") or []
                  if isinstance(r, dict) and now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S
                  and now - float(r.get("registered_at") or 0) >= RENEW_EVERY_S]
    status = _register(s, pending + renew, post, st, now) if (pending or renew) else {}
    with config.locked(_canaries().LOCK):
        fresh = load()
        for f in ("egress",):
            if f in st:
                fresh[f] = st[f]
        st = fresh
        cs = canaries._load()
        # 2) los cebos confirmados se escriben ahora; un conflicto en uno nuevo se descarta (nunca se escribió)
        left = []
        for p in st.get("pending") or []:
            res = status.get(p.get("tid"))
            if res == "ok" and zone:
                text = content(p["kind"], k, p["token"], zone)
                rec = write_decoy(p["home"], p["kind"], text)
                if rec is None:
                    continue   # el sitio dejó de valer: no se planta (el registro caduca solo)
                cs.setdefault("canaries", []).append({
                    "path": p["path"], "token": p["token"], "sha256": hashlib.sha256(text.encode()).hexdigest(),
                    "planted_at": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"), **rec,
                    "home": p["home"],
                    "echo": {"kind": p["kind"], "epoch": p["epoch"], "slot": p["slot"], "tid": p["tid"],
                             "box": p["box"], "registered_at": now, "zone": zone}})
                out["planted"] += 1
            elif res == "conflict":
                continue
            else:
                left.append(p)
        st["pending"] = left
        for c in _live(cs):
            res = status.get(c["echo"]["tid"])
            if res == "ok":
                c["echo"]["registered_at"] = now
            elif res == "conflict" and not any(h.get("tid") == c["echo"]["tid"] for h in st.get("hijacked") or []):
                # registrado antes con nuestra caja y ahora con otra: caducó y lo tomó quien conoce el token
                st.setdefault("hijacked", []).append({"tid": c["echo"]["tid"], "path": c["path"], "at": now})
        for r in st.get("retired") or []:
            if status.get(r.get("tid")) == "ok":
                r["registered_at"] = now
        out["registered"] = sum(1 for v in status.values() if v == "ok")
        if out["planted"]:
            canaries._save(cs)
            from arx.modules import sensors
            sensors.ensure_audit_rules([c["path"] for c in cs.get("canaries", [])])
        else:
            canaries._save(cs)
        _save(st)
    # 3) los ecos
    if doc:
        with config.locked(_canaries().LOCK):
            st = load()
            tracked = _tracked(st, canaries._load(), now)
        entries, why = open_pages(doc, set(tracked), s, fetch) if tracked else ([], "")
        if entries is None:
            out["why"].append(why)
        else:
            with config.locked(_canaries().LOCK):
                st = load()
                new = process(entries, tracked, k, s["net"], doc["_issued"], now, st)
                _save(st)
            out["echoes"] = len(new)
            if new:
                from arx.modules import response
                response.record({"kind": "canary_echo_received", "sev": "info",
                                 "detail": tr("canary echo: {n} new use(s) of bait credentials", n=len(new))})
    out["ok"] = doc is not None
    return out


def due(cfg: dict | None, now: float | None = None) -> bool:
    if _running.is_set() or not settings(cfg)["enabled"]:
        return False
    st = load()
    if not st.get("pending") and not st.get("retired") and not st.get("replant") \
            and not _live(_canaries()._load()):
        return False   # sin cebos de eco: ni una petición
    now = time.time() if now is None else now
    return now - float(st.get("last_sync") or 0) >= SYNC_EVERY_S


def sync_safely(cfg: dict | None) -> None:
    """Para el hilo de guardia: nada de esto tumba la defensa local; nunca dos a la vez."""
    if not _lock.acquire(blocking=False):
        return
    _running.set()
    try:
        sync(config.load_config() or cfg)
    except Exception as e:  # noqa: BLE001
        from arx.modules import response
        response.record({"kind": "canary_echo_error", "sev": "info", "detail": type(e).__name__})
    finally:
        _running.clear()
        _lock.release()


# ── hallazgos: un uso = un aviso, con la historia ────────────────────────────
def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M")


def _where(h: dict) -> str:
    if h.get("via") == "dns":
        return tr("a DNS resolver (via Cloudflare {colo})", colo=h.get("colo") or "?")
    parts = []
    if h.get("asn") is not None:
        parts.append(f"AS{h['asn']}")
    if h.get("asorg"):
        parts.append(h["asorg"])
    where = " ".join(parts) or tr("an unknown network")
    return f"{where} ({h['country']})" if h.get("country") else where


def _live_links(ip: str) -> list[str]:
    """Lo que esa IP tiene abierto ahora mismo con este servidor (sesión SSH o conexión establecida)."""
    from arx.modules import recon, selfnet
    out = []
    try:
        for c in recon.connection_owners():
            if c.get("state") == "ESTABLISHED" and selfnet.canon(c.get("remote_ip")) == ip:
                exe = (c.get("exe") or "?").rsplit("/", 1)[-1]
                out.append(f"{exe}:{c.get('local_port')}")
    except Exception:  # noqa: BLE001
        return []
    return sorted(set(out))[:4]


def findings(now: float | None = None) -> list[dict]:
    """Los ecos de los últimos ECHO_LIVE_S, agrupados por cebo, origen y red (un `aws s3 sync` no son mil avisos)."""
    now = time.time() if now is None else now
    st = load()
    hits = [h for h in st.get("hits") or [] if isinstance(h, dict) and type(h.get("at")) is int]
    hijacked = [h for h in st.get("hijacked") or [] if now - float(h.get("at") or 0) <= ECHO_LIVE_S]
    if not hits and not hijacked:
        return []
    tracked = _tracked(st, _canaries()._load(), now)
    http_at: dict[str, list[int]] = {}
    for h in hits:
        if h.get("via") == "http":
            http_at.setdefault(h["tid"], []).append(h["at"])
    groups: dict[tuple, list[dict]] = {}
    for h in hits:
        if h.get("via") == "dns" and any(abs(h["at"] - t) <= DNS_ABSORB_S for t in http_at.get(h["tid"], [])):
            continue   # el mismo uso visto también por HTTP: uno solo
        net = h.get("asn") if h.get("origin") in ("outside", "scanner", "self") else "dns"
        groups.setdefault((h["tid"], h.get("origin"), net), []).append(h)
    out = []
    for (tid, origin, net), hs in sorted(groups.items(), key=lambda kv: str(kv[0])):
        hs.sort(key=lambda h: h["at"])
        if now - hs[-1]["at"] > ECHO_LIVE_S:
            continue
        out.append(_echo_finding(tid, origin, net, hs, tracked.get(tid) or {}))
    for h in hijacked:
        out.append({"sev": "high", "kind": "canary_echo_hijack", "target": {"path": h.get("path")},
                    "detail": tr("canary echo taken over: {path}", path=h.get("path")),
                    "why": tr("someone registered this bait's token with another key after its registration lapsed: "
                              "only who has a copy of the file knows the token, so the file left this server. Rotate "
                              "it:  sudo arx canaries rotate"),
                    "fp_key": f"canary_echo_hijack|{str(h.get('tid'))[:16]}"})
    return out


# lo visto en local de un cebo (canaries._note_local), en la historia del eco; plantillas literales para el catálogo
_LOCAL_TEXT = {"read": lambda: tr("read on {when} UTC"), "touched": lambda: tr("times or permissions changed on {when} "
                                                                                 "UTC"),
               "modified": lambda: tr("modified on {when} UTC"), "gone": lambda: tr("deleted on {when} UTC")}


def _echo_finding(tid: str, origin: str, net, hs: list[dict], rec: dict) -> dict:
    first, last = hs[0], hs[-1]
    path = rec.get("path") or last.get("path") or "?"
    where = _where(last)
    client = last.get("client") or "other"
    ua = f" · {last['ua']}" if last.get("ua") else ""
    local = [e for e in rec.get("local") or [] if isinstance(e, dict)]
    reads = [e for e in local if e.get("what") in _LOCAL_TEXT]
    story = [tr("bait planted on {when} at {path}", when=str(rec.get("planted_at") or "?")[:10], path=path)]
    if reads:
        story.append(tr("seen here before: {events}", events="; ".join(
            _LOCAL_TEXT[e["what"]]().format(when=_when(float(e.get("at") or 0)))
            + (tr(" by {who}", who=_printable(e["by"], 80)) if e.get("by") else "") for e in reads[-3:])))
    else:
        story.append(tr("no access to it was seen here: Arx may have been blinded, or the file left in a copy of the "
                        "disk or a backup"))
    story.append(tr("used {n} time(s) from {where} between {first} and {last} UTC, with {client}{ua}", n=len(hs),
                    where=where, first=_when(first["at"]), last=_when(last["at"]), client=client, ua=ua))
    ip = last.get("ip")
    links, linked_ip = [], None
    if origin in ("outside", "scanner"):
        for addr in list(dict.fromkeys(h["ip"] for h in reversed(hs) if h.get("ip")))[:5]:
            links = _live_links(addr)
            if links:
                linked_ip = addr
                break
    sev = {"outside": "crit", "scanner": "high", "dns": "high", "self": "med"}.get(origin, "high")
    if origin == "self":
        near = any(abs(float(e.get("at") or 0) - first["at"]) <= SELF_LOCAL_WINDOW_S for e in reads)
        if near:
            sev = "low"   # ya avisado como lectura local: no otra alerta por lo mismo
        story.append(tr("it came from this server itself: a secret scanner or a backup tool of yours, or an "
                        "intruder already inside (the local canary alert says who read it)"))
        detail = tr("canary used from this server: {path}", path=path)
    elif origin == "scanner":
        story.append(tr("a secret scanner checked a copy of the file: if nobody of yours scans backups or "
                        "repositories, an intruder is validating stolen credentials"))
        detail = tr("canary checked by a secret scanner: {path} · {where}", path=path, where=where)
    elif origin == "dns":
        story.append(tr("only its name was resolved (a scanner checking it, or someone about to connect)"))
        detail = tr("canary name resolved: {path}", path=path)
    else:
        story.append(tr("someone used credentials taken from this server, from their own machine"))
        detail = tr("canary used from outside: {path} · {where}", path=path, where=where)
    if links:
        story.append(tr("that address has a connection open to this server right now ({links}): if it is not yours, "
                        "cut it:  sudo arx block {ip}", links=", ".join(links), ip=linked_ip))
    if rec.get("retired"):
        story.append(tr("it is a bait already rotated: it was copied before the rotation"))
    if origin in ("outside", "scanner", "dns"):
        story.append(tr("change the real credentials of that account and find how the file left; then:  "
                        "sudo arx canaries rotate"))
    target = {"path": path, "canary": tid[:16], "origin": origin, "uses": len(hs)}
    for f, v in (("from_ip", ip), ("asn", last.get("asn")), ("country", last.get("country"))):
        if v is not None:
            target[f] = v   # `from_ip`, no `ip`: nada automático bloquea ni comparte por un eco (doctrina)
    return {"sev": sev, "kind": "canary_echo", "detail": detail, "why": " · ".join(story), "target": target,
            "fp_key": f"canary_echo|{tid[:16]}|{origin}|{net}"}


# ── rotar ────────────────────────────────────────────────────────────────────
def rotate(new_key: bool = False, now: float | None = None) -> dict:
    """Época nueva: los cebos de eco intactos se retiran y se plantan otros. Los retirados siguen avisando un año (lo
    robado antes se usa después), salvo con `new_key`: quien leyó canary.key ya sabe cuáles son cebos."""
    now = time.time() if now is None else now
    canaries = _canaries()
    homes, rotated, kept = [], 0, 0
    with config.locked(_canaries().LOCK):
        st = load()
        cs = canaries._load()
        stay = []
        for c in cs.get("canaries", []):
            if not (isinstance(c, dict) and isinstance(c.get("echo"), dict)):
                stay.append(c)
                continue
            if not _remove_decoy(c):
                stay.append(c)   # cambiado o ya no está: no se borra nada que no sea lo plantado
                kept += 1
                continue
            rotated += 1
            homes.append(c.get("home") or os.path.dirname(c["path"]))
            if not new_key:
                st.setdefault("retired", []).append({
                    "tid": c["echo"]["tid"], "box": c["echo"]["box"], "token": c["token"], "path": c["path"],
                    "kind": c["echo"].get("kind"), "planted_at": c.get("planted_at"), "retired_at": now,
                    "registered_at": c["echo"].get("registered_at"), "local": c.get("local") or []})
        cs["canaries"] = stay
        st["retired"] = [r for r in st.get("retired") or [] if now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S]
        st["retired"] = st["retired"][-(MAX_TRACKED - MAX_LIVE):]
        homes += [p.get("home") for p in st.pop("pending", []) or [] if p.get("home")]
        st["epoch"], st["next_slot"] = int(st.get("epoch") or 0) + 1, 0
        if new_key:
            st.pop("retired", None)
            try:
                os.unlink(_key_path())
            except OSError:
                pass
        canaries._save(cs)
        _save(st)
    plan(sorted({h for h in homes if h}), now)
    return {"rotated": rotated, "kept": kept, "homes": len(set(homes))}


# ── estado para la CLI ───────────────────────────────────────────────────────
def status_lines(cfg: dict | None = None, now: float | None = None) -> list[str]:
    now = time.time() if now is None else now
    s = settings(cfg if cfg is not None else config.load_config())
    st = load()
    cs = _canaries()._load()
    live = _live(cs)
    lines = [tr("▸ canary echo  {v}", v=tr("on") if s["enabled"] else tr("off (canaries.echo)"))]
    zone = _zone(s, st)
    lines.append(tr("  zone           {z}", z=zone or tr("not published yet: echo baits wait for it")))
    lines.append(tr("  echo baits     {n} live · {p} waiting for registration · {r} rotated still listening",
                    n=len(live), p=len(st.get("pending") or []), r=len(st.get("retired") or [])))
    if st.get("last_sync"):
        lines.append(tr("  last check     {when} UTC · channel serial {serial}", when=_when(float(st["last_sync"])),
                        serial=st.get("feed_serial", "-")))
    hits = [h for h in st.get("hits") or [] if now - float(h.get("rx") or 0) <= SEEN_KEEP_S]
    lines.append(tr("  echoes (30 d)  {n}", n=len(hits)))
    for h in hits[-5:]:
        lines.append(f"    {_when(h['at'])}  {h.get('origin')}  {_where(h)}  {h.get('client')}")
    return lines


def tracked_paths() -> list[str]:
    return [c["path"] for c in _live(_canaries()._load())]
