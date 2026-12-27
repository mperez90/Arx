"""Arx · canaryecho — el eco externo de los señuelos (0.1.2, idea A del análisis integral, anexo 06-§4.A).

Un señuelo local solo avisa si Arx VE el acceso (auditd o el atime). Un intruso que ciega a Arx (auditd parado,
`touch -a`, una copia del disco) se lo lleva sin ruido. El señuelo con eco lleva dentro una dirección que solo existe
para él (`https://<token>.<zona>`, `db-<token>.<zona>`…): cuando alguien prueba esa credencial desde su máquina, la
petición llega al relevo de la red de Arx (el Worker), que la sella para la caja de ESE canario; la autoridad (NAS) la
firma y la publica en `canary.json`; este host baja solo las páginas de sus canarios que cambiaron, abre lo suyo y abre
un hallazgo `canary_echo` con la historia. Diseño: DevelopDocs/coord/0.1.2-canarios-diseno.md (protocolo v2, tras la
revisión de la pista: DevelopDocs/coord/revisiones/0.1.2-canarios-revision.md).

  · r = HMAC(llave, época|ranura) solo lo sabe este host. Del r salen el token (lo que va en el fichero), el tid (lo que
    el Worker calcula de un disparo) y el pubid (lo que se publica). Quien tiene el fichero tiene el token, no el r: no
    puede registrarlo, ni tomarlo al caducar, ni reconocer su eco en el canal (R2, H1). Una caja X25519 por canario.
  · La llave vive en un llavero (canary.keys) sellado con el TPM2 donde lo hay (tpmseal); cada cebo recuerda con qué
    llave nació y su eco se abre con ESA (H5). En canaries.json no hay tokens (R5).
  · La vuelta: sellada para la caja del canario (AAD atado a red, pubid y hid), firmada por la autoridad; el índice se
    refirma cada hora y un canal parado avisa (H8); las páginas se bajan solo si cambiaron (H9).
  · Nunca un falso crítico por el propio host; un escáner es crítico salvo que su origen esté en tu lista de confianza
    (H16); nunca se reescribe un fichero real ni se planta donde una herramienta lo cargue sola, ni en una raíz web (H17).

Sin red, sin zona o sin canal, los señuelos locales siguen igual. Del host solo salen el r y la caja de cada
canario al registrarlo; nada del host.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from arx import __version__, blindsig, config, consensus, jury, memo, sealbox, tpmseal
from arx.i18n import tr
from arx.modules import treeops

ECHO_URL = "https://telemetry.adsyslabs.com"
REGISTER_PATH = "/canary/v1/register"
FEED_PATH = "/vaccines/canary.json"
SYNC_EVERY_S = 900               # como el canal de los señuelos: el eco llega en ≈ 10-25 min (relevo → NAS → aquí)
RENEW_MIN_S, RENEW_MAX_S = 5 * 86400, 9 * 86400   # renovación con variación aleatoria (H7): no a la vez los de un host
RETIRED_KEEP_S = 365 * 86400     # un cebo rotado sigue avisando un año: lo robado antes se usa meses después
HIT_MAX_AGE_S = 8 * 86400        # el relevo guarda 7 días; un eco más viejo es una repetición
SEEN_MAX = 4096
SEEN_KEEP_S = 30 * 86400
ECHO_LIVE_S = 3 * 86400          # el hallazgo sigue en el barrido 3 días tras su último eco
EPISODE_GAP_S = 6 * 3600         # H15: ecos del mismo origen separados por más de esto son otro episodio (otro aviso)
STALE_MED_S, STALE_HIGH_S = 6 * 3600, 24 * 3600   # H8: el canal sin un índice fresco
HITS_MAX = 200
MAX_LIVE = 16
MAX_TRACKED = 64
REG_BATCH = 8                    # lo que admite el Worker por petición (hasta 5 consultas de D1 por alta: 50 por invocación)
SELF_LOCAL_WINDOW_S = 6 * 3600   # R3: un eco del propio host con una lectura local cerca: ya se avisó
DNS_ABSORB_S = 300
TIMEOUT_S = 20
MAX_RESPONSE = 4 * 1024 * 1024
CLOCK_SKEW_S = consensus.CLOCK_SKEW_S
SEALED_MAX = 2048
POW_DEFAULT_BITS, POW_MAX_BITS = 20, 28
KEY_ROTATE_MIN_S = 7 * 86400     # R5: una lectura ajena de la llave rota como mucho una vez por semana
KEYS_NAME = "canary.keys"
TOKEN_RE = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_KID = re.compile(r"[0-9a-f]{16}")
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


# ── derivación (vectores compartidos con el Worker: tests/vectors/canary.json) ──
def reg_secret(key: bytes, epoch: int, slot: int) -> bytes:
    """r: lo que solo este host sabe de un canario (32 bytes). Se manda al Worker al registrarlo y nunca se publica."""
    if type(epoch) is not int or type(slot) is not int or epoch < 0 or slot < 0:
        raise ValueError("epoch and slot are non-negative integers")
    return hmac.new(key, f"arx-canary-reg-v2|{epoch}|{slot}".encode(), hashlib.sha256).digest()


def token_of(r: bytes) -> str:
    """El token del fichero (32 hex, 128 bits). Sacarle el r es invertir SHA-256."""
    return hashlib.sha256(b"arx-canary-token-v2|" + r).digest()[:16].hex()


def tid_for(token: str) -> str:
    """Lo que el Worker calcula de un disparo (y guarda): SHA-256 del token."""
    return hashlib.sha256(b"arx-canary-id-v1|" + token.encode("ascii")).hexdigest()


def pubid_of(r: bytes) -> str:
    """Lo que se publica en el canal: del r, no del token (quien tiene el fichero no reconoce su eco)."""
    return hashlib.sha256(b"arx-canary-pub-v1|" + r).hexdigest()


def box_secret(key: bytes, r: bytes) -> bytes:
    """La secreta X25519 de la caja de ESTE canario (una por canario: D1 no agrupa los de un host por su caja)."""
    return hmac.new(key, b"arx-canary-box-v2|" + r, hashlib.sha256).digest()


def box_public(key: bytes, r: bytes) -> str:
    return sealbox.x25519(box_secret(key, r), sealbox.BASE).hex()


def zone_index(key: bytes, epoch: int, slot: int, n: int) -> int:
    """R4: con varias zonas neutras, cada canario de cada host en una distinta y no adivinable (HMAC de la llave)."""
    return int.from_bytes(hmac.new(key, f"arx-canary-zone-v1|{epoch}|{slot}".encode(), hashlib.sha256)
                          .digest()[:4], "big") % max(1, n)


def pow_nonce(r: bytes, bits: int, limit: int = 1 << 34) -> str:
    """R1: la prueba de trabajo de un alta (SHA-256 de «arx-canary-pow-v1|» ‖ r ‖ nonce con `bits` ceros delante)."""
    if bits <= 0:
        return "0" * 16
    target = 1 << (256 - bits)
    head = hashlib.sha256(b"arx-canary-pow-v1|" + r)
    for n in range(limit):
        h = head.copy()
        nonce = n.to_bytes(8, "big")
        h.update(nonce)
        if int.from_bytes(h.digest(), "big") < target:
            return nonce.hex()
    raise ValueError("no proof of work found")


def pow_ok(r: bytes, nonce_hex: str, bits: int) -> bool:
    if bits <= 0:
        return True
    try:
        nonce = bytes.fromhex(nonce_hex)
    except (TypeError, ValueError):
        return False
    return len(nonce) == 8 and int.from_bytes(hashlib.sha256(b"arx-canary-pow-v1|" + r + nonce).digest(), "big") < \
        (1 << (256 - bits))


def _cred(key: bytes, token: str, field: str, n: int, alphabet: str) -> str:
    """Material falso determinista para un campo del cebo: sin marca y sin relación visible con el token."""
    stream = sealbox.hkdf(hmac.new(key, f"arx-canary-cred-v2|{token}|{field}".encode(), hashlib.sha256).digest(),
                          b"", b"arx-canary-cred-v2", 4 * n)
    limit = 256 - 256 % len(alphabet)   # rechazo por módulo: sin sesgo hacia las primeras letras del alfabeto
    out = [alphabet[b % len(alphabet)] for b in stream if b < limit]
    if len(out) < n:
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


def content(kind: str, key: bytes, token: str, zone: str, ports: dict | None = None) -> str:
    """El contenido del cebo de eco: verosímil, inerte y sin ninguna marca de Arx (diseño §10). Con `ports` lleva el
    nombre propio del cliente (ownecho) y los puertos en que escucha su testigo."""
    if ports is None:
        host = web = hostname(kind, token, zone)
        db = f"{host}:5432"
    else:
        from arx.modules import ownecho
        host = f"{ownecho.own_label(kind, token)}.{zone}"
        web = f"{host}:{ports['es' if kind == 'env' else kind]}"
        db = f"{host}:{ports['pg']}" if kind == "env" else ""
    if kind == "s3":   # R2/MinIO: el endpoint es parte de la credencial (con una AKIA, la probarían contra AWS)
        return ("[backup]\n"
                f"aws_access_key_id = {_cred(key, token, 'akid', 32, _HEXDIGITS)}\n"
                f"aws_secret_access_key = {_cred(key, token, 'secret', 64, _HEXDIGITS)}\n"
                f"endpoint_url = https://{web}\n"
                "region = auto\n")
    if kind == "env":
        return ("NODE_ENV=production\n"
                f"DATABASE_URL=postgres://app:{_cred(key, token, 'dbpw', 24, _ALNUM)}@{db}/app?sslmode=require\n"
                f"SEARCH_URL=https://elastic:{_cred(key, token, 'espw', 20, _ALNUM)}@{web}\n"
                f"SECRET_KEY_BASE={_cred(key, token, 'skb', 64, _HEXDIGITS)}\n")
    if kind == "kube":
        jwt = ".".join((_b64url({"alg": "RS256", "kid": _cred(key, token, 'kid', 43, _B64URL)}),
                        _b64url({"iss": "kubernetes/serviceaccount",
                                 "kubernetes.io/serviceaccount/namespace": "kube-system",
                                 "kubernetes.io/serviceaccount/service-account.name": "deploy-admin",
                                 "sub": "system:serviceaccount:kube-system:deploy-admin"}),
                        _cred(key, token, 'jwtsig', 342, _B64URL)))
        return ("apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n"
                f"    server: https://{web}\n  name: prod\n"
                "contexts:\n- context:\n    cluster: prod\n    user: deploy-admin\n  name: prod\n"
                "current-context: prod\npreferences: {}\nusers:\n- name: deploy-admin\n  user:\n"
                f"    token: {jwt}\n")
    if kind == "npm":
        return (f"@internal:registry=https://{web}/\n"
                f"//{web}/:_authToken=npm_{_cred(key, token, 'npm', 36, _ALNUM)}\n"
                "always-auth=true\n")
    if kind == "git":
        return f"https://deploy-bot:glpat-{_cred(key, token, 'glpat', 20, _B64URL)}@{web}\n"
    raise ValueError(f"unknown echo canary kind: {kind}")


def valid_zone(zone) -> bool:
    """Un nombre DNS de verdad, en minúsculas, de al menos dos etiquetas, sin IP ni comodines."""
    if not isinstance(zone, str) or not 3 <= len(zone) <= 100 or zone != zone.lower():
        return False
    labels = zone.split(".")
    return len(labels) >= 2 and all(_ZONE_LABEL.fullmatch(lb) for lb in labels) and not labels[-1].isdigit()


def parse_label(host: str, zone: str) -> str | None:
    """El token de un nombre `[prefijo-]<32 hex>.<zona>` (lo que hace el Worker y el sondeo DNS de la autoridad)."""
    if not isinstance(host, str) or not valid_zone(zone):
        return None
    h = host.strip().rstrip(".").lower()
    if not h.endswith("." + zone):
        return None
    m = _LABEL_RE.fullmatch(h[:-len(zone) - 1])
    return m.group(2) if m else None


def echo_aad(net: str, pubid: str, hid: str) -> bytes:
    return consensus.canonical({"ctx": "arx-canary-echo-v2", "net": net, "pubid": pubid, "hid": hid})


def open_echo(sealed_b64: str, key: bytes, r: bytes, net: str, pubid: str, hid: str) -> dict | None:
    """El claro de un eco si abre con la caja de este canario y su contenido es el de su entrada; si no, None."""
    if not isinstance(sealed_b64, str) or len(sealed_b64) > SEALED_MAX:
        return None
    try:
        blob = base64.b64decode(sealed_b64, validate=True)
        plain = json.loads(sealbox.open_from(box_secret(key, r), blob, echo_aad(net, pubid, hid)))
    except (ValueError, TypeError):
        return None
    if not isinstance(plain, dict) or plain.get("ctx") != "arx-canary-echo-v2" or plain.get("v") != 2 \
            or plain.get("net") != net or plain.get("pubid") != pubid or plain.get("hid") != hid \
            or type(plain.get("at")) is not int or plain.get("via") not in ("http", "dns"):
        return None
    return plain


# ── configuración y estado ───────────────────────────────────────────────────
def _trust_list(c: dict) -> list:
    """H16: los orígenes que tú dices que son tuyos (un escáner tuyo de respaldos o repositorios): «AS123» o un CIDR."""
    out = []
    for item in (c.get("trust") if isinstance(c.get("trust"), list) else [])[:64]:
        s = str(item).strip()
        if re.fullmatch(r"(?i)as[0-9]{1,10}", s):
            out.append(int(s[2:]))
            continue
        net = _trust_net(s)
        if net is not None:
            out.append(net)
    return out


def _trust_net(s: str):
    """B2: una red de confianza no puede ser más ancha que un /16 (IPv4) o un /32 (IPv6): un proveedor entero no es
    «un escáner tuyo»."""
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None
    return net if net.prefixlen >= (16 if net.version == 4 else 32) else None


def settings(cfg: dict | None) -> dict:
    c = (cfg or {}).get("canaries") if isinstance((cfg or {}).get("canaries"), dict) else {}
    n = (cfg or {}).get("network") if isinstance((cfg or {}).get("network"), dict) else {}
    net = n.get("net") if n.get("net") in jury.NETS else "prod"
    zones = [z for z in ([c.get("echo_zone")] + list(c.get("echo_zones") or []) if isinstance(c.get("echo_zones"), list)
                         else [c.get("echo_zone")]) if valid_zone(z)]   # un laboratorio; si no, las del índice
    url = str(c.get("echo_url") or ECHO_URL).rstrip("/")
    listen = c.get("echo", True) is not False
    relay = listen and (cfg or {}).get("vaccines_enabled") is not False
    own = c.get("own_zone") if listen and valid_zone(c.get("own_zone")) else None   # B67: un nombre tuyo (ownecho)
    return {"enabled": relay or bool(own), "listen": listen, "relay": relay, "own": own,
            "url": url, "zones": zones, "net": net, "trust": _trust_list(c),
            "pow_bits": c.get("echo_pow_bits") if type(c.get("echo_pow_bits")) is int else None}


def _path():
    return config.state_dir() / "canary_echo.json"


def _keys_path():
    return config.state_dir() / KEYS_NAME


def _stamp(path) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (str(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


_load_cache: dict = {"stamp": None, "data": None}


def load() -> dict:
    """El estado del eco. En memoria mientras no cambien ni el fichero ni el llavero (cada escritura es un rename: inodo
    nuevo): el guardián lo mira en cada vuelta. X4: la ruta de los pendientes y los retirados va cifrada en disco; aquí
    se abre (en la CLI fuera de su ventana, no: quedan `sealed`, sin ruta)."""
    from arx.modules import canaryops
    stamp = _stamp(_path())
    key = (stamp, _stamp(_keys_path()), canaryops.may_open())
    if stamp is not None and _load_cache["stamp"] == key:
        return copy.deepcopy(_load_cache["data"])
    st = config.read_json(_path(), {})
    data = st if isinstance(st, dict) else {}
    for field in ("pending", "retired"):
        if isinstance(data.get(field), list):
            data[field] = [_open_entry(x) if isinstance(x, dict) else x for x in data[field]]
    _load_cache["stamp"], _load_cache["data"] = (key, copy.deepcopy(data)) if stamp else (None, None)
    return data


def _save(st: dict) -> None:
    out = dict(st)
    for field in ("pending", "retired"):
        if isinstance(out.get(field), list):
            out[field] = [_seal_entry(x) if isinstance(x, dict) else x for x in out[field]]
    for field in ("hits", "hijacked"):   # X4: de un uso o una toma, solo el pubid (la ruta sale del registro)
        if isinstance(out.get(field), list):
            out[field] = [{k: v for k, v in x.items() if k != "path"} if isinstance(x, dict) else x for x in out[field]]
    config.write_json(_path(), out)   # estricta: lo visto (hid) es la antirrepetición


def _machine() -> str:
    """Huella de la máquina (H19): /etc/machine-id y el UUID del producto (DMI). Un clon con el estado dentro la cambia:
    compartiría ecos con el original. La de VMs clonadas de una plantilla suele cambiar al menos una de las dos."""
    parts = []
    for path in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid"):
        try:
            with open(path, "rb") as f:
                parts.append(f.read(256).strip())
        except OSError:
            parts.append(b"")
    if not any(parts):
        return ""
    return hashlib.sha256(b"|".join(parts)).hexdigest()[:16]


# ── el llavero (R5: sellado con el TPM2 donde lo hay; H5: una llave por época que se recuerda) ──
def _kid(key: bytes) -> str:
    return hashlib.sha256(b"arx-canary-kid-v1|" + key).hexdigest()[:16]


def _keys_mode(blob: bytes | None) -> str | None:
    """«tpm2», «plain», «unknown» (un fichero que no es un sobre) o None (no hay)."""
    if blob is None:
        return None
    return tpmseal.sealed_kind(blob) or "unknown"   # fusión con L3: el sobre v2 (Arx sella con el TPM él mismo)


_ring_cache: dict = {"stamp": None, "ring": None}
RING = "arx-canary-keys"
RING_TIMEOUT_S = 10.0          # sellar o abrir con el TPM tarda; un gate ocupado contesta un poco después
RING_REPLY_MAX = 1 << 20


def _ask_ring(op: str, data: bytes) -> bytes:
    """El gate sella o abre el llavero con el TPM: el valor de autorización (tpm-auth.key) solo lo lee el gate
    (rev-gatepin14, U2). Si no contesta, SealUnavailable (se aplaza, como un TPM que no contesta); si dice que no abre,
    SealGone."""
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": op, "data": base64.b64encode(bytes(data)).decode("ascii")},
                             timeout=RING_TIMEOUT_S, limit=RING_REPLY_MAX)
    if isinstance(r, dict) and r.get("ok") and isinstance(r.get("data"), str):
        try:
            return base64.b64decode(r["data"], validate=True)
        except ValueError:
            pass
    elif isinstance(r, dict) and r.get("why") == "invalid":
        raise tpmseal.SealGone("the canary keyring does not open on this machine")
    raise tpmseal.SealUnavailable("the gate did not seal or open the canary keyring now")


def _ring_open(blob: bytes) -> bytes:
    """El llavero abierto: uno sellado con el TPM, por el gate; uno en claro, aquí."""
    if tpmseal.sealed_kind(blob) != "tpm2":
        return tpmseal.unseal(RING, blob)
    return _ask_ring("ring_open", blob)


def _ring_seal(data: bytes) -> bytes:
    """El llavero sellado: con TPM, por el gate; sin él, en claro, aquí."""
    if not tpmseal.available():
        return tpmseal.seal(RING, data)
    return _ask_ring("ring_seal", data)


def keyring() -> dict:
    """{"keys": {kid: hex}, "current": kid, "mode": tpm2|plain|unknown|None}. Se llama con el cerrojo tomado.

    En memoria mientras el fichero no cambie (inodo, tamaño, mtime): cada barrido mira los cebos, y abrirlo cada vez
    sería un systemd-creds decrypt por barrido con TPM y una lectura más para la regla de auditd de la llave."""
    try:
        st = os.stat(_keys_path())
        stamp = (str(_keys_path()), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    except FileNotFoundError:
        stamp = None
    if stamp is not None and _ring_cache["stamp"] == stamp and _ring_cache["ring"] is not None:
        r = _ring_cache["ring"]
        return {"keys": dict(r["keys"]), "current": r["current"], "mode": r["mode"]}
    ring = _read_keyring()
    if ring.pop("unavailable", False):   # fusión con L3 (A1): no se recuerda; la vuelta siguiente lo vuelve a abrir
        return {"keys": {}, "current": None, "mode": ring["mode"]}
    _ring_cache["stamp"], _ring_cache["ring"] = (stamp, ring) if stamp is not None else (None, None)
    return {"keys": dict(ring["keys"]), "current": ring["current"], "mode": ring["mode"]}


def _read_keyring() -> dict:
    try:
        with open(_keys_path(), "rb") as f:
            blob = f.read(1 << 20)
    except FileNotFoundError:
        blob = None
    mode = _keys_mode(blob)
    try:
        d = json.loads(_ring_open(blob)) if blob is not None else {}
    except tpmseal.SealUnavailable:   # fusión con L3 (A1): el TPM no contesta AHORA: ni se recuerda ni se toma por roto
        return {"keys": {}, "current": None, "mode": mode, "unavailable": True}
    except ValueError:
        return {"keys": {}, "current": None, "mode": mode}
    if not isinstance(d, dict):
        d = {}
    keys = {k: v for k, v in (d.get("keys") or {}).items() if _KID.fullmatch(str(k)) and _HEX64.fullmatch(str(v))
            and _kid(bytes.fromhex(v)) == k}
    cur = d.get("current") if d.get("current") in keys else None
    return {"keys": keys, "current": cur, "mode": mode}


def _write_keyring(ring: dict) -> str:
    """El llavero sellado (tpmseal), escritura atómica 0600. Devuelve el modo con que quedó.

    Verificación de la pista, T1: nunca baja de nivel. Si el que hay va sellado con el TPM y el sellado nuevo sale en
    claro (un fallo pasajero del TPM o de su gestor), no se escribe: se queda el viejo y se lanza OSError."""
    try:
        blob = _ring_seal(json.dumps({"v": 1, "keys": ring["keys"], "current": ring["current"]},
                                     sort_keys=True).encode())
    except ValueError as e:   # fusión con L3 (A1): con TPM, un fallo al sellar ya no sale en claro: se reintenta después
        raise OSError(f"the TPM did not seal the canary key: {e}"[:200]) from None
    try:
        with open(_keys_path(), "rb") as f:
            old_mode = _keys_mode(f.read(64))
    except FileNotFoundError:
        old_mode = None
    if old_mode == "tpm2" and _keys_mode(blob) != "tpm2":
        raise OSError("the TPM did not seal the canary key: the sealed one stays")
    config.write_file(_keys_path(), blob)
    return _keys_mode(blob) or "plain"


def current_key(create: bool = True) -> tuple[str | None, bytes | None]:
    """(kid, llave) de la llave en vigor; la crea (sellada) la primera vez."""
    with config.locked(_canaries().LOCK):
        ring = keyring()
        if ring["current"]:
            return ring["current"], bytes.fromhex(ring["keys"][ring["current"]])
        if not create:
            return None, None
        if os.path.exists(_keys_path()) and ring["mode"] != "plain" and ring["mode"] is not None and not ring["keys"]:
            # existe y no abre (otro TPM, un sobre roto): no se pisa en silencio. H6 lo avisa; rotate --new-key decide
            raise OSError("canary.keys does not open on this machine")
        k = os.urandom(32)
        ring["keys"][_kid(k)] = k.hex()
        ring["current"] = _kid(k)
        _write_keyring(ring)
        return ring["current"], k


def key_for(kid: str | None) -> bytes | None:
    if not kid:
        return None
    with config.locked(_canaries().LOCK):
        v = keyring()["keys"].get(kid)
    return bytes.fromhex(v) if v else None


def _new_key() -> str | None:
    """Una llave nueva en vigor; las viejas se quedan (sus cebos siguen escuchando). None si el TPM no la selló (T1)."""
    with config.locked(_canaries().LOCK):
        ring = keyring()
        k = os.urandom(32)
        ring["keys"][_kid(k)] = k.hex()
        ring["current"] = _kid(k)
        try:
            _write_keyring(ring)
        except OSError:
            return None
        return ring["current"]


def _prune_keys(used: set[str]) -> None:
    """Fuera las llaves que ya no usa ningún cebo (vivo, pendiente o retirado que escucha), salvo la vigente."""
    with config.locked(_canaries().LOCK):
        ring = keyring()
        keep = {k: v for k, v in ring["keys"].items() if k in used or k == ring["current"]}
        if keep != ring["keys"]:
            ring["keys"] = keep
            try:
                _write_keyring(ring)
            except OSError:
                pass   # T1: sin sellar no se reescribe; se poda en otra vuelta


# ── B4: el registro de los cebos de eco, cifrado en disco con una llave del llavero ──
def _paths_key(kid: str | None) -> bytes | None:
    k = key_for(kid)
    return hmac.new(k, b"arx-canary-paths-v1", hashlib.sha256).digest() if k else None


_MARKS = ("locked", "sealed")


def _seal(pk: bytes, body: dict, pubid) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + sealbox.aead_encrypt(pk, nonce, json.dumps(body, sort_keys=True).encode(),
                                                         str(pubid).encode())).decode()


def _unseal(pk: bytes | None, enc, pubid) -> dict | None:
    if pk is None:
        return None
    try:
        raw = base64.b64decode(enc or "", validate=True)
        d = json.loads(sealbox.aead_decrypt(pk, raw[:12], raw[12:], str(pubid).encode()))
    except (ValueError, TypeError):
        return None
    return d if isinstance(d, dict) else None


def seal_record(c: dict) -> dict:
    """Un cebo de eco para canaries.json (B4 y X4): todo lo suyo cifrado (ChaCha20-Poly1305, llave derivada de la de su
    época, nonce aleatorio, AAD = su pubid): ruta, hogar, inodo, huella, fechas y lo visto en local. Fuera, solo su
    pubid y el id de su llave. Uno que este proceso no abrió (sin llave, o la CLI) se guarda tal como estaba."""
    e = c.get("echo") or {}
    if "enc" in c and not c.get("path"):
        return {k: v for k, v in c.items() if k not in _MARKS}
    pk = _paths_key(e.get("kid"))
    body = {k: v for k, v in c.items() if k not in _MARKS + ("enc",)}
    if pk is None or not c.get("path"):
        return {"echo": {"pubid": e.get("pubid"), "kid": e.get("kid")}, "path": "", "locked": True}
    return {"echo": {"pubid": e.get("pubid"), "kid": e.get("kid")}, "enc": _seal(pk, body, e.get("pubid"))}


def open_record(c: dict) -> dict:
    """Lo contrario de seal_record. Sin su llave (borrada, otro TPM): `path` vacío y `locked` (H6 lo avisa)."""
    e = c.get("echo") or {}
    d = _unseal(_paths_key(e.get("kid")), c.get("enc"), e.get("pubid"))
    if d is None or not isinstance(d.get("path"), str):
        return {**c, "path": "", "home": None, "locked": True}
    if not isinstance(d.get("echo"), dict):   # el formato de la primera pasada (B4): solo ruta y hogar
        return {**{k: v for k, v in c.items() if k != "enc"}, "path": d["path"], "home": d.get("home")}
    return d


def sealed_record(c: dict) -> dict:
    """El registro sin abrir (X1: la CLI fuera de su ventana): sin ruta; se guarda tal como estaba."""
    return {**c, "path": "", "home": None, "sealed": True}


def _seal_entry(p: dict) -> dict:
    """Un pendiente o un retirado (X4): su ruta y su hogar, cifrados con la llave con que nació su cebo."""
    if "enc" in p and not p.get("path"):
        return {k: v for k, v in p.items() if k not in _MARKS}
    rest = {k: v for k, v in p.items() if k not in ("path", "home", "enc") + _MARKS}
    pk = _paths_key(p.get("kid"))
    if pk is None or not p.get("path"):
        return rest
    return {**rest, "enc": _seal(pk, {"path": p["path"], "home": p.get("home")}, p.get("pubid"))}


def _open_entry(p: dict) -> dict:
    from arx.modules import canaryops
    if "enc" not in p:
        return p
    if not canaryops.may_open():
        return {**p, "path": "", "home": None, "sealed": True}
    d = _unseal(_paths_key(p.get("kid")), p.get("enc"), p.get("pubid"))
    if d is None or not isinstance(d.get("path"), str):
        return {**p, "path": "", "home": None, "locked": True}
    return {**{k: v for k, v in p.items() if k != "enc"}, "path": d["path"], "home": d.get("home")}


def label(e: dict) -> str:
    """Cómo se nombra un cebo de eco en avisos y en el registro de eventos (X4): su id (el inicio de su pubid, el de
    `arx canaries list`) y su tipo, nunca su ruta."""
    return tr("echo bait {id} ({kind})", id=str(e.get("pubid") or "?")[:16], kind=str(e.get("kind") or "?"))


# ── transporte (con la familia de direcciones elegida: H11, alternar IPv4/IPv6) ──
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


def _connect(host: str, port: int, timeout, family: int) -> socket.socket:
    err: OSError | None = None
    for af, kind, proto, _canon, sa in socket.getaddrinfo(host, port, family, socket.SOCK_STREAM):
        sock = socket.socket(af, kind, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(sa)
            return sock
        except OSError as e:
            err = e
            sock.close()
    raise err or OSError("no address")


def _opener(family: int = 0):
    if not family:
        return urllib.request.build_opener(_NoRedirect)

    class _S(http.client.HTTPSConnection):
        def connect(self):
            self.sock = self._context.wrap_socket(_connect(self.host, self.port, self.timeout, family),
                                                  server_hostname=self.host)

    class _P(http.client.HTTPConnection):
        def connect(self):
            self.sock = _connect(self.host, self.port, self.timeout, family)

    class _HS(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_S, req, context=self._context)

    class _HP(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_P, req)

    return urllib.request.build_opener(_NoRedirect, _HS(), _HP())


def _url_ok(url: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
    except ValueError:
        return False
    if u.username is not None or u.password is not None or not host:
        return False
    return u.scheme == "https" or (u.scheme == "http" and host == "127.0.0.1")


def _http(url: str, body: dict | None = None, family: int = 0) -> tuple[int, bytes, dict]:
    if not _url_ok(url):
        raise ValueError("the echo URL must be https")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"})
    try:
        with _opener(family).open(req, timeout=TIMEOUT_S) as r:   # URL de la configuración (https); sin redirecciones
            raw, status, headers = r.read(MAX_RESPONSE + 1), r.status, dict(r.headers.items())
    except urllib.error.HTTPError as e:
        try:
            raw, status, headers = e.read(65536), e.code, {}
        finally:
            e.close()
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    return status, raw, {k.lower(): v for k, v in headers.items()}


def _post(url: str, body: dict) -> tuple[int, dict]:
    status, raw, _h = _http(url, body)
    try:
        out = json.loads(raw or b"{}")
    except ValueError:
        out = {}
    return status, out if isinstance(out, dict) else {}


def _get(url: str) -> bytes:
    status, raw, _h = _http(url)
    if status != 200:
        raise OSError(f"HTTP {status}")
    return raw


def _get_index(url: str, family: int = 0) -> tuple[bytes, str | None]:
    """El índice y la IP desde la que el relevo vio la petición (x-arx-you): la de salida de ESTE momento."""
    status, raw, headers = _http(url, family=family)
    if status != 200:
        raise OSError(f"HTTP {status}")
    return raw, headers.get("x-arx-you")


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
    vale (ya hay algo con ese nombre, un enlace, un directorio ajeno o con permisos de más).

    Revisión de la pista, H12: entre `mkdir(".aws")` y su `open`, el dueño del hogar puede cambiar el directorio recién
    creado por OTRO (uno de root que tenga en su hogar: renombrar dentro del mismo padre no pide permiso sobre lo
    movido), y root le hacía fchown/fchmod a ESE. Ahora, antes de cambiar nada, se comprueba sobre el propio
    descriptor que es el que acabamos de crear: nuestro, 0700, sin enlaces (nlink 2) y vacío."""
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
                if dst.st_uid != os.geteuid() or dst.st_mode & 0o777 != 0o700 or dst.st_nlink != 2 or os.listdir(dfd):
                    return None   # no es el que creamos: no se le cambia el dueño ni se escribe dentro
                os.fchown(dfd, *owner)
                os.fchmod(dfd, 0o700)
            elif dst.st_uid not in (owner[0], 0) or dst.st_mode & 0o022:
                return None   # un ~/.aws de otro, o escribible por otros: ahí no
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | safepath.NOFOLLOW, 0o600,
                     dir_fd=dfd)
        try:
            with safepath.or_gone(dfd, name):
                config.write_all(fd, data.encode())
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
    """¿Sigue el cebo siendo el que plantó Arx? Solo con stat (H13): leerlo sería una lectura más para auditd y el
    atime, y la detección local la tomaría por la de un intruso. Mismo inodo, tamaño, mtime y ctime que al plantarlo."""
    try:
        st = os.stat(c["path"], follow_symlinks=False)
    except (OSError, KeyError):
        return False
    return (st.st_ino, st.st_size, st.st_mtime_ns) == (c.get("inode"), c.get("size"), c.get("mtime_ns")) \
        and st.st_ctime_ns == c.get("ctime_ns") and (st.st_mode & 0o170000) == 0o100000


def _remove_decoy(c: dict) -> bool:
    from arx.modules import safepath
    try:
        st = os.stat(c["path"], follow_symlinks=False)
    except OSError:
        return False
    return _intact(c) and safepath.unlink(c["path"], expect=(st.st_dev, st.st_ino))


def _web_roots() -> list[str]:
    try:
        from arx.modules import webroots
        return [os.path.abspath(r) for r in webroots.roots() if r]
    except Exception:  # noqa: BLE001 - sin poder saberlo, nada cambia (y --in en una raíz web lo frena la comprobación)
        return []


def _under(path: str, roots: list[str]) -> bool:
    p = os.path.abspath(path)
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)


# ── el plan: cebos de eco pendientes de registro ─────────────────────────────
def _canaries():
    from arx.modules import canaries
    return canaries


def _live(cs: dict) -> list[dict]:
    return [c for c in cs.get("canaries", []) if isinstance(c, dict) and isinstance(c.get("echo"), dict)]


def _rec_r(e: dict) -> tuple[bytes, bytes] | None:
    """(llave, r) de un cebo (vivo, pendiente o retirado) con la llave con que NACIÓ (H5); None si ya no está."""
    k = key_for(e.get("kid"))
    if k is None or type(e.get("epoch")) is not int or type(e.get("slot")) is not int:
        return None
    return k, reg_secret(k, e["epoch"], e["slot"])


def plan(locations: list[str], now: float | None = None) -> list[dict]:
    """Un cebo de eco por sitio (en turno de tipo), pendiente hasta que el Worker confirme su registro: el fichero no
    se escribe antes. Nunca en una raíz web (H17): lo descargaría cualquiera, y su eco sería ruido."""
    now = time.time() if now is None else now
    web = _web_roots()
    with config.locked(_canaries().LOCK):
        kid, k = current_key()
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
            path = target_path(home, kind)
            if _under(path, web):
                continue
            r = reg_secret(k, epoch, slot)
            slot += 1
            if os.path.lexists(path):
                continue   # ya hay algo con ese nombre: nunca se toca
            token = token_of(r)
            p = {"home": home, "path": path, "kind": kind, "kid": kid, "epoch": epoch, "slot": slot - 1,
                 "tid": tid_for(token), "pubid": pubid_of(r), "box": box_public(k, r), "at": now}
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
    if not doc or doc.get("ctx") != "arx-canary-feed-v2" or doc.get("kind") != "canary-feed" \
            or doc.get("net") != s["net"] or type(doc.get("serial")) is not int or not _index_ok(doc):
        return None, tr("invalid signature: discarded unopened")
    issued = consensus._parse(doc.get("issued"))
    if issued is None or issued.timestamp() > now + CLOCK_SKEW_S:
        return None, tr("invalid signature: discarded unopened")
    if doc["serial"] < int(st.get("feed_serial") or 0):
        return None, tr("package older than the one applied: possible replay attack")
    zones = [z for z in doc.get("zones") or [] if valid_zone(z)][:16] if isinstance(doc.get("zones"), list) else []
    bits = doc.get("pow_bits") if type(doc.get("pow_bits")) is int and 0 <= doc["pow_bits"] <= POW_MAX_BITS \
        else POW_DEFAULT_BITS
    relay = relay_ok(doc.get("relay"), s["net"], zones + list(s.get("zones") or []))
    return {**doc, "_delegation_serial": d["serial"], "_issued": issued.timestamp(), "zones": zones,
            "pow_bits": bits, "ticket_pk": _jwk_pk(doc.get("ticket_jwk")), "relay": relay}, ""


def relay_ok(v, net: str, zones: list[str]) -> str | None:
    """X3: el relevo del eco que trae el índice firmado (puede ser otro Worker, en otra cuenta: W2). Solo un origen
    https (http solo a 127.0.0.1 en un laboratorio), sin usuario, ruta ni consulta, y fuera de las zonas del eco (un
    nombre ahí sería un disparo). Lo que no cumple, se ignora: se sigue con la dirección de arranque."""
    if not isinstance(v, str) or len(v) > 200:
        return None
    try:
        u = urllib.parse.urlsplit(v)
        host, _port = (u.hostname or "").lower(), u.port   # el puerto, solo para validarlo (ValueError)
    except ValueError:
        return None
    if not host or u.username is not None or u.password is not None or u.query or u.fragment \
            or u.path not in ("", "/"):
        return None
    loop = host in ("127.0.0.1", "::1", "localhost")
    if not (u.scheme == "https" or (u.scheme == "http" and loop and net != "prod")):
        return None
    if any(host == z or host.endswith("." + z) for z in zones if isinstance(z, str) and z):
        return None
    return f"{u.scheme}://{u.netloc.lower()}"


def relay_url(cfg: dict | None = None) -> str:
    """X3: dónde dar de alta, bajar las páginas y recoger los tickets: el relevo del último índice firmado; sin él, la
    dirección de arranque (la de la red, o `canaries.echo_url` en un laboratorio)."""
    s = settings(cfg if cfg is not None else config.load_config())
    r = load().get("relay")
    return r if isinstance(r, str) and relay_ok(r, s["net"], []) == r else s["url"]


def _jwk_pk(j) -> dict | None:
    """La pública RSA de los tickets (R1), del índice firmado; None si no la trae o no tiene forma."""
    try:
        def num(v: str) -> int:
            return int.from_bytes(base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)), "big")
        n, e = num(j["n"]), num(j["e"])
    except (TypeError, KeyError, ValueError, AttributeError):
        return None
    return {"n": hex(n), "e": hex(e)} if 2048 <= n.bit_length() <= 4096 and e in (3, 65537) else None


# ── R1: tickets ciegos (solo para un host que late en la red: peers) ─────────
TICKET_STOCK = 8
TICKET_WEEK_S = 7 * 86400
TICKET_WEEKS = 4


def _ticket_valid(t: dict, now: float) -> bool:
    try:
        body = base64.b64decode(t["msg"])[32:].decode("ascii")
        w = int(body.split("|")[1]) if body.startswith("arx-ticket-v1|") else -1
    except (KeyError, ValueError, IndexError, TypeError, UnicodeDecodeError):
        return False
    cur = int(now // TICKET_WEEK_S)
    return cur - TICKET_WEEKS < w <= cur


def ticket_requests(now: float | None = None) -> list[str]:
    """Mensajes cegados para pedir tickets en el próximo latido (hasta 4), si el canal publica la llave de tickets y el
    host tiene menos de TICKET_STOCK entre guardados y pedidos. El host guarda el mensaje y el factor para quitar el
    cegado; la autoridad solo ve el cegado."""
    now = time.time() if now is None else now
    with config.locked(_canaries().LOCK):
        st = load()
        pk = st.get("ticket_pk")
        if not isinstance(pk, dict):
            return []
        pk = {"n": int(pk["n"], 16), "e": int(pk["e"], 16)}
        pend = [p for p in st.get("ticket_pending") or [] if now - float(p.get("at") or 0) < 7 * 86400]
        have = len(st.get("tickets") or []) + len(pend)
        out = []
        week = int(now // TICKET_WEEK_S)
        for _ in range(max(0, min(4, TICKET_STOCK - have))):
            # W3: la semana va dentro del mensaje (el relevo acepta esa y las 3 siguientes)
            msg = blindsig.prepare(f"arx-ticket-v1|{week}|{os.urandom(16).hex()}".encode())
            blinded, inv = blindsig.blind(pk, msg)
            pend.append({"h": hashlib.sha256(blinded).hexdigest(), "msg": base64.b64encode(msg).decode(),
                         "inv": hex(inv), "at": now})
            out.append(base64.b64encode(blinded).decode())
        st["ticket_pending"] = pend[-TICKET_STOCK:]
        _save(st)
    return out


def collect_tickets(ident: dict, net: str, url: str | None = None, post=None, now: float | None = None) -> int:
    """Recoge del relevo las firmas ciegas de este nodo (petición firmada con su llave), les quita el cegado y las guarda
    como tickets. Devuelve cuántos tickets nuevos."""
    now = time.time() if now is None else now
    st0 = load()
    if not isinstance(st0.get("ticket_pk"), dict) or not st0.get("ticket_pending"):
        return 0   # nada pedido: ni una petición
    obj = {"ctx": "arx-req-v1", "net": net, "path": "/canary/v1/mytickets", "at": int(now), "node": ident["node"]}
    try:
        sealed = consensus.seal(obj, ident["secret"]) if ident.get("secret") else consensus.node_seal(obj)
    except Exception:  # noqa: BLE001 - 0.1.2 (gatesign): sin firma del gate, en la vuelta siguiente
        return 0
    req = {"node": ident["node"], **sealed}
    try:
        status, resp = (post or _post)((url or ECHO_URL).rstrip("/") + "/canary/v1/mytickets", req)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return 0
    rows = resp.get("tickets") if status == 200 and isinstance(resp.get("tickets"), list) else []
    added = 0
    with config.locked(_canaries().LOCK):
        st = load()
        pk = st.get("ticket_pk")
        if not isinstance(pk, dict):
            return 0
        pk = {"n": int(pk["n"], 16), "e": int(pk["e"], 16)}
        pend = {p["h"]: p for p in st.get("ticket_pending") or [] if isinstance(p, dict)}
        stock = list(st.get("tickets") or [])
        for r in rows:
            p = pend.pop(r.get("h"), None) if isinstance(r, dict) else None
            if p is None:
                continue
            try:
                msg = base64.b64decode(p["msg"])
                sig = blindsig.finalize(pk, msg, base64.b64decode(r["sig"], validate=True), int(p["inv"], 16))
            except (ValueError, TypeError, KeyError):
                continue
            stock.append({"msg": p["msg"], "sig": base64.b64encode(sig).decode()})
            added += 1
        st["tickets"], st["ticket_pending"] = stock[-2 * TICKET_STOCK:], list(pend.values())
        _save(st)
    return added


def page_url(s: dict, b: int) -> str:
    return f"{s['url']}/vaccines/canary-{b + 1}.json"


def open_pages(doc: dict, pubids: set[str], s: dict, fetch, cache: dict) -> tuple[list | None, list, str]:
    """(ecos, descartes) de los cubos de `pubids` que cambiaron desde la última vez (H9: una página con el mismo sha256
    que la ya procesada no se vuelve a bajar). Cada página, cotejada con el índice. Nada a medias."""
    n = doc["buckets"]
    echoes, drops = [], []
    seen = cache.get("pages") if isinstance(cache.get("pages"), dict) and cache.get("buckets") == n else {}
    fresh = {}
    for b in sorted({jury.bucket(p, n) for p in pubids}):
        sha = doc["pages"][b]
        if seen.get(str(b)) == sha:
            fresh[str(b)] = sha
            continue
        try:
            raw = fetch(page_url(s, b))
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            return None, [], f"page {b + 1} unavailable"
        if not isinstance(raw, (bytes, bytearray)) or hashlib.sha256(raw).hexdigest() != sha:
            return None, [], f"page {b + 1} does not match its index"
        try:
            page = json.loads(raw)
        except ValueError:
            page = None
        if not isinstance(page, dict) or page.get("ctx") != "arx-canary-page-v2" or page.get("net") != s["net"] \
                or page.get("bucket") != b or page.get("buckets") != n or not isinstance(page.get("echoes"), list):
            return None, [], f"page {b + 1} does not match its index"
        echoes += [e for e in page["echoes"] if isinstance(e, dict) and e.get("pubid") in pubids]
        drops += [x for x in page.get("drops") or [] if isinstance(x, dict) and x.get("pubid") in pubids]
        fresh[str(b)] = sha
    cache["pages"], cache["buckets"] = fresh, n
    return echoes, drops, ""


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


def _trusted(hit: dict, trust: list) -> bool:
    if hit.get("asn") is not None and hit["asn"] in [t for t in trust if isinstance(t, int)]:
        return True
    try:
        addr = ipaddress.ip_address(hit.get("ip") or "")
    except ValueError:
        return False
    return any(not isinstance(t, int) and addr.version == t.version and addr in t for t in trust)


def origin_of(hit: dict, own_ips: set[str], trust: list | None = None) -> str:
    """De dónde vino, por reglas deterministas: el propio host, un origen de tu lista de confianza (H16), un escáner de
    secretos, solo DNS o fuera."""
    if hit.get("ip") and hit["ip"] in own_ips:
        return "self"
    if trust and _trusted(hit, trust):
        return "trusted"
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
    except Exception:  # noqa: BLE001
        pass
    ips |= {e.get("ip") for e in st.get("egress") or [] if isinstance(e, dict) and e.get("ip")}
    return ips


def _tracked(st: dict, cs: dict, now: float) -> dict[str, dict]:
    """pubid → registro, de lo que este host mira en el canal: los cebos vivos y los retirados que aún escuchan."""
    out = {}
    for c in _live(cs):
        e = c["echo"]
        out[e["pubid"]] = {"kid": e.get("kid"), "epoch": e.get("epoch"), "slot": e.get("slot"), "path": c["path"],
                           "kind": e.get("kind"), "planted_at": c.get("planted_at"), "local": c.get("local") or [],
                           "box": e.get("box"), "own": e.get("own"), "registered_at": e.get("registered_at")}
    for r in st.get("retired") or []:
        if isinstance(r, dict) and now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S and r.get("pubid") not in out:
            out[r["pubid"]] = {"kid": r.get("kid"), "epoch": r.get("epoch"), "slot": r.get("slot"),
                               "path": r.get("path"), "kind": r.get("kind"), "planted_at": r.get("planted_at"),
                               "local": r.get("local") or [], "retired": True, "box": r.get("box"),
                               "own": r.get("own"), "registered_at": r.get("registered_at")}
    return out


def process(entries: list, tracked: dict, net: str, issued: float, now: float, st: dict, trust=None) -> list[dict]:
    """Los ecos nuevos de este host: cada `hid` una vez, abiertos con la llave con que nació su cebo, en la ventana."""
    seen = st.setdefault("seen", {})
    own = _own_ips(st)
    new = []
    for e in entries:
        pubid, hid = e.get("pubid"), e.get("hid")
        if not (isinstance(pubid, str) and _HEX64.fullmatch(pubid) and isinstance(hid, str) and TOKEN_RE.fullmatch(hid)):
            continue
        if hid in seen or pubid not in tracked:
            continue
        seen[hid] = now
        kr = _rec_r(tracked[pubid])
        plain = open_echo(e.get("sealed"), kr[0], kr[1], net, pubid, hid) if kr else None
        if plain is None:
            # un sobre para un canario nuestro que no abre: la llave cambió o se perdió (H6). Se cuenta y se avisa
            st["rejected"] = int(st.get("rejected") or 0) + 1
            st["rejected_at"] = now
            continue
        if plain["at"] < now - HIT_MAX_AGE_S or plain["at"] > issued + CLOCK_SKEW_S:
            continue
        hit = {"pubid": pubid, "hid": hid, "rx": now, **_clean(plain)}
        hit["origin"] = origin_of(hit, own, trust)
        new.append(hit)
    if len(seen) > SEEN_MAX or any(now - float(v) > SEEN_KEEP_S for v in seen.values()):
        keep = sorted(((v, h) for h, v in seen.items() if now - float(v) <= SEEN_KEEP_S), reverse=True)[:SEEN_MAX]
        st["seen"] = {h: v for v, h in keep}
    hits = (st.get("hits") or []) + new
    st["hits"] = [h for h in hits if now - float(h.get("rx") or 0) <= SEEN_KEEP_S][-HITS_MAX:]
    return new


# ── un ciclo ─────────────────────────────────────────────────────────────────
def _zones(s: dict, st: dict) -> list[str]:
    return s["zones"] or [z for z in st.get("zones") or [] if valid_zone(z)]


def _register(s: dict, items: list[dict], post, st: dict, now: float) -> dict[str, str]:
    """{pubid: estado} de lo registrado (ok, conflict, quota, work) en lotes; lo que no llegó, sin estado."""
    out: dict[str, str] = {}
    for i in range(0, len(items), REG_BATCH):
        batch = items[i:i + REG_BATCH]
        body = [{"r": it["r"].hex(), "box": it["box"], **({"pow": it["pow"]} if it.get("pow") else {}),
                 **({"ticket": it["ticket"]} if it.get("ticket") else {})} for it in batch]
        try:
            status, resp = (post or _post)(s["url"] + REGISTER_PATH,
                                           {"ctx": "arx-canary-reg-v2", "net": s["net"], "items": body})
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            break
        if status != 200 or not isinstance(resp.get("items"), list):
            break
        want = {it["pubid"] for it in batch}
        for r in resp["items"]:
            if isinstance(r, dict) and r.get("status") in ("ok", "conflict", "quota", "work", "ticket") \
                    and r.get("pubid") in want:
                out[r["pubid"]] = r["status"]
        _note_egress(st, resp.get("you"), now)
    return out


def _note_egress(st: dict, ip, now: float) -> None:
    """La IP de salida de este host según el relevo (al registrar y al bajar el índice): lo que dispare desde aquí
    mismo se reconoce como propio. Se guardan las 8 últimas (IPv4 e IPv6 por separado, si las hay)."""
    from arx.modules import selfnet
    you = selfnet.canon(ip) if isinstance(ip, str) else None
    if you:
        eg = [e for e in st.get("egress") or [] if isinstance(e, dict) and e.get("ip") != you]
        st["egress"] = (eg + [{"ip": you, "at": now}])[-8:]


def _reset_for_clone(st: dict, cs: dict) -> None:
    """Un clon con el estado dentro compartiría ecos con el original: sus cebos de eco se retiran (los intactos, del
    disco), llave nueva y se vuelven a plantar en los mismos sitios."""
    homes, keep = [], []
    for c in cs.get("canaries", []):
        if isinstance(c, dict) and isinstance(c.get("echo"), dict):
            _remove_decoy(c)
            homes.append(c.get("home"))
            continue
        keep.append(c)
    cs["canaries"] = keep
    homes += [p.get("home") for p in st.get("pending") or [] if p.get("home")]
    try:
        treeops.remove(_keys_path(), missing_ok=False)
    except OSError:
        pass
    for f in ("pending", "retired", "seen", "hits", "hijacked", "rejected", "page_cache", "own"):
        st.pop(f, None)
    st["epoch"], st["next_slot"], st["machine"] = int(st.get("epoch") or 0) + 1, 0, _machine()
    st["replant"] = sorted({h for h in homes if h})


def _pow_items(pending: list[dict], bits: int, tickets: list[dict] | None = None) -> list[dict]:
    """Las altas: con un ticket ciego si lo hay (R1: sin trabajo), si no con la prueba de trabajo."""
    out = []
    tickets = tickets if tickets is not None else []
    for p in pending:
        kr = _rec_r(p)
        if kr is None:
            continue
        if tickets:
            out.append({"pubid": p["pubid"], "r": kr[1], "box": p["box"], "ticket": tickets.pop(0)})
        else:
            out.append({"pubid": p["pubid"], "r": kr[1], "box": p["box"], "pow": pow_nonce(kr[1], bits)})
    return out


def _note_reject(st: dict, why: str | None, now: float) -> bool:
    """H15: un rechazo del canal es UN aviso por episodio (mismo motivo seguido); True si hay que avisarlo."""
    cur = st.get("reject_episode") if isinstance(st.get("reject_episode"), dict) else None
    if why is None:
        st.pop("reject_episode", None)
        return False
    if cur and cur.get("why") == why:
        return False
    st["reject_episode"] = {"why": why, "since": now}
    return True


def sync(cfg: dict | None = None, post=None, fetch=None, now: float | None = None, master: str | None = None,
         fetch_index=None) -> dict:
    """Un ciclo: el índice (zonas, dificultad, frescura e IP de salida), registrar lo pendiente y renovar, escribir los
    cebos confirmados, y abrir los ecos que lleguen. Nunca lanza por la red: sin canal, lo local sigue igual."""
    from arx.modules import response, vaccines
    cfg = cfg if cfg is not None else config.load_config()
    s = settings(cfg)
    now = time.time() if now is None else now
    out = {"ok": False, "registered": 0, "planted": 0, "echoes": 0, "why": []}
    if not s["listen"]:
        out["why"].append("disabled (canaries.echo)")
        return out
    canaries = _canaries()
    with config.locked(canaries.LOCK):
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
    owned = any(t.get("own") for t in tracked.values())   # también los ya rotados, con la zona propia quitada
    if not s["enabled"] and not owned:
        out["why"].append("disabled (canaries.echo)")
        return out
    if not tracked and not st.get("pending") and not st.get("replant"):
        out["ok"] = True
        return out
    if st.get("replant"):
        plan(st["replant"], now)
        with config.locked(canaries.LOCK):
            st = load()
            st.pop("replant", None)
            _save(st)
    if s["own"] or owned:   # B67: los cebos con un nombre tuyo; lo que no se pueda plantar así va con la zona del relevo
        from arx.modules import ownecho
        mine = ownecho.turn(cfg, s, now)
        out["planted"], out["echoes"] = mine["planted"], mine["echoes"]
        with config.locked(canaries.LOCK):
            st = load()
            needed = bool(st.get("pending")) or any(not t.get("own") for t in tracked.values())
            if not needed and st.pop("fresh_at", None):   # nada que escuchar en el canal: su frescura deja de contar
                _save(st)
        if not s["relay"] or not needed:
            _prune_keys(_used_kids())
            out["ok"] = not mine["own"].get("why")
            return out
    fetch = fetch or _get
    lab_master = vaccines.network_settings(cfg)["lab_master"]
    master = (lab_master or vaccines.ASL_PUBKEY) if master is None else master
    doc, you = None, None
    fam = socket.AF_INET6 if st.get("fam") == "6" else socket.AF_INET   # H11: una vuelta por IPv4 y otra por IPv6
    try:
        if fetch_index is not None:
            raw, you = fetch_index(s["url"] + FEED_PATH, fam)
        elif fetch is not _get:
            raw, you = fetch(s["url"] + FEED_PATH), None
        else:
            try:
                raw, you = _get_index(s["url"] + FEED_PATH, fam)
            except OSError:
                raw, you = _get_index(s["url"] + FEED_PATH, 0)   # sin esa familia: la que haya
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        raw = None
        out["why"].append("echo channel unavailable")
    why = None
    if raw is not None:
        doc, why = open_index(raw, s, master, now, st)
        if doc is None:
            out["why"].append(why)
    with config.locked(canaries.LOCK):
        st = load()
        st["fam"] = "4" if st.get("fam") == "6" else "6"
        _note_egress(st, you, now)
        if _note_reject(st, why if raw is not None and doc is None else None, now):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("canary echo channel rejected: {why}", why=why)})
        if doc:
            st["feed_serial"], st["delegation_serial"] = doc["serial"], doc["_delegation_serial"]
            st["fresh_at"] = max(float(st.get("fresh_at") or 0), doc["_issued"])
            if doc["zones"]:
                st["zones"] = doc["zones"]
            st["pow_bits"] = doc["pow_bits"]
            if doc.get("ticket_pk"):
                st["ticket_pk"] = doc["ticket_pk"]
            st["dropped_24h"] = doc.get("dropped_24h") if type(doc.get("dropped_24h")) is int else 0
            st["relay"] = doc.get("relay") or s["url"]   # X3: el del índice firmado, o el de arranque
        relay = st.get("relay") if isinstance(st.get("relay"), str) and relay_ok(st["relay"], s["net"], []) \
            else s["url"]
        _save(st)
        cs = canaries._load()
        zones = _zones(s, st)
        bits = s["pow_bits"] if s["pow_bits"] is not None else int(st.get("pow_bits", POW_DEFAULT_BITS))
        pending = [p for p in st.get("pending") or [] if isinstance(p, dict)] if zones else []
        renew = []
        for e in [c["echo"] for c in _live(cs)] + [r for r in st.get("retired") or [] if isinstance(r, dict) and
                                                  now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S]:
            if not e.get("own") and now >= float(e.get("renew_at") or 0):
                kr = _rec_r(e)
                if kr is not None:
                    renew.append({"pubid": e["pubid"], "r": kr[1], "box": e["box"]})
    with config.locked(canaries.LOCK):   # R1: los tickets que haya se gastan aquí (uno por alta)
        st2 = load()
        stock = [t for t in st2.get("tickets") or [] if isinstance(t, dict) and _ticket_valid(t, now)]
        items = _pow_items(pending, bits, stock)
        st2["tickets"] = stock
        _save(st2)
    items += renew
    sr = {**s, "url": relay}   # X3: alta, páginas y tickets, en el relevo del índice
    status = _register(sr, items, post, st, now) if items else {}
    with config.locked(canaries.LOCK):
        fresh = load()
        if "egress" in st:
            fresh["egress"] = st["egress"]
        st = fresh
        cs = canaries._load()
        left = []
        for p in st.get("pending") or []:
            res = status.get(p.get("pubid"))
            kr = _rec_r(p)
            if res == "ok" and zones and kr is not None:
                zone = zones[zone_index(kr[0], p["epoch"], p["slot"], len(zones))]
                text = content(p["kind"], kr[0], token_of(kr[1]), zone)
                out["planted"] += plant_one(cs, p, text, now, zone)
            elif res == "conflict" or kr is None:
                continue
            else:
                left.append(p)
        st["pending"] = left
        for e in [c["echo"] for c in _live(cs)] + [r for r in st.get("retired") or [] if isinstance(r, dict)]:
            res = status.get(e.get("pubid"))
            if res == "ok":
                e["registered_at"], e["renew_at"] = now, now + random.uniform(RENEW_MIN_S, RENEW_MAX_S)
            elif res == "conflict" and not any(h.get("pubid") == e["pubid"] for h in st.get("hijacked") or []):
                # solo quien sabe el r llega a registrarlo: el estado de este host se filtró
                st.setdefault("hijacked", []).append({"pubid": e["pubid"], "kind": e.get("kind"), "at": now})
        out["registered"] = sum(1 for v in status.values() if v == "ok")
        canaries._save(cs)
        if out["planted"]:
            watch_paths(cs)
        _save(st)
    if doc:
        with config.locked(canaries.LOCK):
            st = load()
            tracked = {k: t for k, t in _tracked(st, canaries._load(), now).items() if not t.get("own")}
            cache = dict(st.get("page_cache") or {})
        entries, drops, why = open_pages(doc, set(tracked), sr, fetch, cache) if tracked else ([], [], "")
        if entries is None:
            out["why"].append(why)
        else:
            with config.locked(canaries.LOCK):
                st = load()
                new = process(entries, tracked, s["net"], doc["_issued"], now, st, s["trust"])
                st["page_cache"] = cache
                for d in drops:
                    if type(d.get("n")) is int and type(d.get("day")) is int:
                        st.setdefault("drops", {})[f"{d['pubid']}:{d['day']}"] = {"pubid": d["pubid"], "day": d["day"],
                                                                                 "n": d["n"], "at": now}
                st["drops"] = {k: v for k, v in (st.get("drops") or {}).items() if now - v.get("at", 0) < 8 * 86400}
                _save(st)
            out["echoes"] += len(new)
            if new:
                response.record({"kind": "canary_echo_received", "sev": "info",
                                 "detail": tr("canary echo: {n} new use(s) of bait credentials", n=len(new))})
    _prune_keys(_used_kids())
    out["ok"] = doc is not None
    return out


def plant_one(cs: dict, p: dict, text: str, now: float, zone: str, own: dict | None = None) -> int:
    """Escribe un cebo pendiente y lo apunta en `cs` (lo guarda quien llama). 0 si el sitio dejó de valer: no se planta
    (su registro caduca solo)."""
    rec = write_decoy(p["home"], p["kind"], text)
    if rec is None:
        return 0
    echo = {"kind": p["kind"], "kid": p["kid"], "epoch": p["epoch"], "slot": p["slot"], "tid": p["tid"],
            "pubid": p["pubid"], "box": p["box"], "registered_at": now,
            "renew_at": now + random.uniform(RENEW_MIN_S, RENEW_MAX_S), "zone": zone}
    if own:
        echo["own"] = own
    cs.setdefault("canaries", []).append({
        "path": p["path"], "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "planted_at": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"), **rec,
        "home": p["home"], "echo": echo})
    return 1


def watch_paths(cs: dict) -> None:
    """H18: sin poder poner la regla de auditd, el cebo queda igual (el atime sigue mirando)."""
    try:
        from arx.modules import sensors
        sensors.ensure_audit_rules([c["path"] for c in cs.get("canaries", [])])
    except Exception:  # noqa: BLE001
        pass


def _used_kids() -> set[str]:
    with config.locked(_canaries().LOCK):
        st = load()
        cs = _canaries()._load()
        now = time.time()
        used = {c["echo"].get("kid") for c in _live(cs)}
        used |= {p.get("kid") for p in st.get("pending") or []}
        used |= {r.get("kid") for r in st.get("retired") or [] if now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S}
    return {k for k in used if k}


def due(cfg: dict | None, now: float | None = None) -> bool:
    s = settings(cfg)
    if _running.is_set() or not s["listen"]:
        return False
    st = load()
    if not s["enabled"] and not isinstance(st.get("own"), dict):
        return False   # sin relevo ni nombre propio; con cebos propios ya rotados se sigue preguntando al testigo
    if not st.get("pending") and not st.get("retired") and not st.get("replant") and not _live_count():
        return False   # sin cebos de eco: ni una petición
    now = time.time() if now is None else now
    return now - float(st.get("last_sync") or 0) >= SYNC_EVERY_S


_live_memo: dict = {"stamp": None, "n": 0}


def _live_count() -> int:
    """Cuántos cebos de eco vivos hay, sin abrir canaries.json mientras no cambie (due() se mira en cada vuelta)."""
    stamp = _stamp(config.state_dir() / "canaries.json")
    if stamp is None or _live_memo["stamp"] != stamp:
        _live_memo["n"] = len(_live(_canaries()._load()))
        _live_memo["stamp"] = stamp
    return _live_memo["n"]


def sync_now(cfg: dict | None = None) -> dict:
    """Una vuelta pedida por la CLI (en el guardián o en su ventana): espera a la del hilo del eco si la hay."""
    if not _lock.acquire(timeout=120):
        return {"ok": False, "why": ["busy"]}
    _running.set()
    try:
        return sync(cfg)
    finally:
        _running.clear()
        _lock.release()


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


# ── R5: lecturas ajenas de la llave (auditd, regla arx_canarykey) ────────────
def note_key_read(events: list[list[str]], now: float | None = None) -> list[dict]:
    """Una lectura de canary.keys o del registro de los cebos (canaries.json, canary_echo.json) que no es de Arx.

    Verificación de la pista, T4: un aviso por LECTOR (programa y cuenta) y episodio. La primera vez que un lector
    aparece: alto (con la llave en claro, además rotación con llave nueva, como mucho una vez por semana); si vuelve (un
    respaldo nocturno): medio y sin rotar, una vez por episodio, con cómo excluirlo del respaldo o darlo por conocido
    (`arx canaries known-reader <programa>`, con cuenta); uno conocido, nada. Sellada con el TPM, todo un nivel menos:
    el sobre copiado no abre en otra máquina. Una lectura denegada es un intento: medio."""
    from arx.modules import canaries
    now = time.time() if now is None else now
    out = []
    for ev in events:
        a = canaries.audit_fields(ev)
        if a is None or canaries.own_event(a):
            continue
        ok = a.get("success") == "yes"
        if a.get("op") != "read" and ok:
            continue   # escribir o cambiar atributos de lo de Arx lo cubre la autoprotección; aquí, quién LEE
        who = canaries.who_of(a)
        rkey = f"{a.get('exe') or '?'}|{a.get('auid') or ('uid' + str(a.get('uid')))}"
        registry = not any(os.path.basename(n) == KEYS_NAME for n in a.get("names") or [])
        with config.locked(canaries.LOCK):
            mode = keyring()["mode"]
            st = load()
            readers = st.setdefault("key_readers", {})
            r = readers.get(rkey)
            # X1: los conocidos, en la configuración (con cuenta), no en el estado: escribir canary_echo.json a mano no
            # hace conocido a nadie
            known = str(a.get("exe")) in _known_readers()
            first = r is None
            episode = first or now - float(r.get("last") or 0) > EPISODE_GAP_S
            readers[rkey] = {"first": (r or {}).get("first", now), "last": now}
            st["key_readers"] = dict(sorted(readers.items(), key=lambda kv: kv[1]["last"])[-64:])
            last_rot = float(st.get("key_rotated_at") or 0)
            _save(st)
        if known or not episode:
            continue
        action, failed = "", False
        if ok and first and mode == "plain" and now - last_rot >= KEY_ROTATE_MIN_S:
            failed = not rotate(new_key=True, now=now)["new_key"]
            with config.locked(canaries.LOCK):
                st = load()
                st["key_rotated_at"] = now
                _save(st)
            action = tr("the echo baits were rotated with a new key on their own") if not failed else \
                tr("no new key could be sealed: the baits were rotated with the key that was read")
        elif not ok:
            action = tr("the read was denied")
        elif mode == "tpm2":
            action = tr("no rotation: the key is sealed with this machine's TPM")
        elif not first:
            action = tr("no rotation: this reader was seen before ({when} UTC); if it is your backup, exclude "
                        "canary.keys from it, or mark it:  sudo arx canaries known-reader {exe}",
                        when=_when(float(readers[rkey]["first"])), exe=a.get("exe") or "?")
        else:
            action = tr("no rotation: it was already rotated less than a week ago")
        sev = "high" if ok and first and (mode == "plain" or registry) else "med"
        if mode == "tpm2" and not registry and sev == "high":
            sev = "med"
        if failed:   # X5: dicho y avisado, no callado
            out.append({"sev": "high", "kind": "canary_echo_key", "target": {"rotation": "failed"},
                        "detail": tr("could not rotate the canary echo key: no new key could be sealed"),
                        "why": tr("the baits keep the key they had (if it was read, whoever read it can still compute "
                                  "their tokens). Check the TPM and try again:  sudo arx canaries rotate --new-key"),
                        "fp_key": f"canary_echo_key|rotate_failed|{int(now // 86400)}"})
        out.append({"sev": sev, "kind": "canary_key_read", "target": {"path": (a.get("names") or [""])[0], "by": who,
                                                                      **({"rotate_failed": True} if failed else {})},
                    "detail": tr("Arx's canary registry was read by {who}", who=who) if registry else
                    tr("the canary key was read by {who}", who=who),
                    "why": tr("whoever reads it knows which files are baits and can compute their tokens; a backup of "
                              "/var/lib/arx copies it too (exclude canary.keys from backups). {action}",
                              action=action),
                    "fp_key": f"canary_key_read|{rkey}|{int(now // EPISODE_GAP_S)}"})
    return out


def known_reader(exe: str) -> bool:
    """T4: da por conocido un lector (un respaldo tuyo) de la llave de los cebos: sus lecturas no avisan. En la
    configuración (`canaries.known_readers`), como `trust`: lo escribe la CLI con cuenta (X1)."""
    if not isinstance(exe, str) or not exe.startswith("/") or len(exe) > 4096 or "\n" in exe:
        return False
    cfg = config.load_config_disk() or {}
    if not isinstance(cfg.get("canaries"), dict):
        cfg["canaries"] = {}
    lst = [x for x in cfg["canaries"].get("known_readers") or [] if isinstance(x, str)]
    if exe not in lst:
        lst.append(exe)
    cfg["canaries"]["known_readers"] = lst[-64:]
    config.save_config(cfg)
    return True


def _known_readers() -> set[str]:
    c = (config.load_config() or {}).get("canaries")
    return {x for x in (c.get("known_readers") or []) if isinstance(x, str)} if isinstance(c, dict) else set()


def key_paths() -> list[str]:
    """Lo que vigila la regla `arx_canarykey`: la llave (R5). El registro ya no dice dónde están los cebos (B4, X4):
    leerlo no es leer un secreto, y `arx status` o `arx doctor` lo leen."""
    return [str(_keys_path())]


# ── hallazgos: un aviso por episodio, con la historia ────────────────────────
def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M")


def _where(h: dict) -> str:
    if h.get("via") == "own":   # lo contó tu testigo: la dirección, sin más
        return h.get("ip") or tr("an unknown network")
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


def _episodes(hs: list[dict]) -> list[list[dict]]:
    """H15: los ecos de un mismo cebo y origen, en episodios: más de EPISODE_GAP_S sin ecos abre otro."""
    eps: list[list[dict]] = []
    for h in sorted(hs, key=lambda h: h["at"]):
        if eps and h["at"] - eps[-1][-1]["at"] <= EPISODE_GAP_S:
            eps[-1].append(h)
        else:
            eps.append([h])
    return eps


def findings(now: float | None = None) -> list[dict]:
    """Los ecos de los últimos ECHO_LIVE_S, por cebo, origen, red y episodio; y los avisos del canal (parado, llave,
    inundado, tomado)."""
    now = time.time() if now is None else now
    st = load()
    cs = _canaries()._load()
    tracked = _tracked(st, cs, now)
    out = _channel_findings(st, tracked, now)
    hits = [h for h in st.get("hits") or [] if isinstance(h, dict) and type(h.get("at")) is int]
    http_at: dict[str, list[int]] = {}
    for h in hits:
        if h.get("via") == "http":
            http_at.setdefault(h["pubid"], []).append(h["at"])
    groups: dict[tuple, list[dict]] = {}
    for h in hits:
        if h.get("via") == "dns" and any(abs(h["at"] - t) <= DNS_ABSORB_S for t in http_at.get(h["pubid"], [])):
            continue   # el mismo uso visto también por HTTP: uno solo
        if h.get("via") == "own":
            net = h.get("ip")
        else:
            net = h.get("asn") if h.get("origin") in ("outside", "scanner", "self", "trusted") else "dns"
        groups.setdefault((h["pubid"], h.get("origin"), net), []).append(h)
    for (pubid, origin, net), hs in sorted(groups.items(), key=lambda kv: str(kv[0])):
        for ep in _episodes(hs):
            # lo que cuenta tu testigo pudo esperar a que este servidor volviera: vale desde que llegó
            if now - max(h.get("rx") or 0 if h.get("via") == "own" else h["at"] for h in ep) > ECHO_LIVE_S:
                continue
            out.append(_echo_finding(pubid, origin, net, ep, tracked.get(pubid) or {}))
    return out


def _channel_findings(st: dict, tracked: dict, now: float) -> list[dict]:
    from arx.modules import ownecho
    out = ownecho.findings(st, tracked, now)
    relayed = {k: t for k, t in tracked.items() if not t.get("own")}
    if relayed:
        # H8: sin un índice fresco el canal no avisa de nada; que se sepa
        fresh = float(st.get("fresh_at") or 0) or min((float(t.get("registered_at") or now) for t in relayed.values()),
                                                      default=now)
        age = now - fresh
        if age > STALE_MED_S:
            sev = "high" if age > STALE_HIGH_S else "med"
            out.append({"sev": sev, "kind": "canary_echo_stale", "target": {"since": int(fresh)},
                        "detail": tr("canary echo channel stale for {h} h", h=int(age // 3600)),
                        "why": tr("no fresh signed echo channel since {when} UTC: a use of a bait would not reach this "
                                  "server (relay or authority down, a network filter, or someone holding the channel "
                                  "back). Check:  sudo arx canaries echo", when=_when(fresh)),
                        "fp_key": f"canary_echo_stale|{sev}|{int(fresh)}"})
    if tracked:
        # H6: la llave de algún cebo ya no está o ya no es la suya; o llegan sobres nuestros que no abren. Se recalcula
        # solo si cambió el llavero o los cebos (X25519 en Python: unos ms por cebo, en cada barrido no). Los del nombre
        # propio no la necesitan para avisar: su uso lo cuenta el testigo
        broken = _broken_keys(relayed)
        failed = st.get("rotate_failed_at")
        if failed and now - float(failed) <= ECHO_LIVE_S:   # X5: se pidió una llave nueva y no se pudo sellar
            out.append({"sev": "high", "kind": "canary_echo_key", "target": {"rotation": "failed"},
                        "detail": tr("could not rotate the canary echo key: no new key could be sealed"),
                        "why": tr("the baits keep the key they had (if it was read, whoever read it can still compute "
                                  "their tokens). Check the TPM and try again:  sudo arx canaries rotate --new-key"),
                        "fp_key": f"canary_echo_key|rotate_failed|{int(float(failed) // 86400)}"})
        if _plain_with_tpm():   # T1: la llave en claro en una máquina con TPM (se selló antes, o el TPM falló al crearla)
            out.append({"sev": "high", "kind": "canary_echo_key", "target": {"mode": "plain"},
                        "detail": tr("canary echo key on disk in clear although this machine has a TPM"),
                        "why": tr("a copy of /var/lib/arx would carry it: seal it with the TPM by rotating with a new "
                                  "key:  sudo arx canaries rotate --new-key"),
                        "fp_key": "canary_echo_key|plain_with_tpm"})
        if broken or (int(st.get("rejected") or 0) > 0 and now - float(st.get("rejected_at") or 0) <= ECHO_LIVE_S):
            out.append({"sev": "high", "kind": "canary_echo_key", "target": {"canaries": broken[:8],
                                                                              "rejected": int(st.get("rejected") or 0)},
                        "detail": tr("canary echo key missing or changed: {n} bait(s) cannot open their echo",
                                     n=len(broken) or int(st.get("rejected") or 0)),
                        "why": tr("canary.keys was deleted, replaced or no longer opens on this machine, or echoes "
                                  "arrive that it cannot open: plant new baits and their use is reported again. If you "
                                  "did not do it, someone with root touched Arx's state:  sudo arx canaries rotate "
                                  "--new-key"),
                        "fp_key": f"canary_echo_key|{len(broken)}|{int(st.get('rejected') or 0)}"})
    for k, d in (st.get("drops") or {}).items():   # H2: usos que el relevo no guardó (inundado)
        if d.get("pubid") in tracked and now - float(d.get("at") or 0) <= ECHO_LIVE_S and int(d.get("n") or 0) > 0:
            name = label({"pubid": d["pubid"], "kind": tracked[d["pubid"]].get("kind")})
            out.append({"sev": "high", "kind": "canary_echo_flooded",
                        "target": {"canary": d["pubid"][:16], "dropped": d["n"]},
                        "detail": tr("your witness counted {n} more use(s) of {path} than it could keep", n=d["n"],
                                     path=name) if d.get("own") else
                        tr("relay flooded: {n} use(s) of {path} were not recorded", n=d["n"], path=name),
                        "why": tr("the first uses of a bait always arrive; these came after them. The bait is in use: treat "
                                  "it as an intrusion") if d.get("own") else
                        tr("the first uses of a bait always arrive; these came after them, while someone was "
                           "flooding the relay's limits. The bait is in use: treat it as an intrusion"),
                        "fp_key": f"canary_echo_flooded|{d['pubid'][:16]}|{d.get('day')}"})
    for h in st.get("hijacked") or []:
        if now - float(h.get("at") or 0) <= ECHO_LIVE_S:
            out.append({"sev": "high", "kind": "canary_echo_hijack", "target": {"canary": str(h.get("pubid"))[:16]},
                        "detail": tr("canary echo taken over: {path}", path=label(h)),
                        "why": tr("someone registered this bait with another key: that needs the bait's secret, which "
                                  "only this server's state holds, so the state left this server. Rotate with a new "
                                  "key:  sudo arx canaries rotate --new-key"),
                        "fp_key": f"canary_echo_hijack|{str(h.get('pubid'))[:16]}"})
    return out


_broken_memo: dict = {"sig": None, "broken": []}
_tpm_memo = memo.Memo(ttl=3600.0, retry=30.0, retry_max=900.0, size=1)


def _plain_with_tpm() -> bool:
    """¿Llavero en claro con un TPM utilizable? Mirado como mucho cada hora (has-tpm2 es un proceso); si el llavero no
    se puede leer, no se recuerda nada."""
    def ask():
        try:
            with open(_keys_path(), "rb") as f:
                mode = _keys_mode(f.read(64))
        except OSError:
            return memo.UNKNOWN
        return mode == "plain" and tpmseal.available()
    return bool(_tpm_memo.get(None, ask, False))


def _broken_keys(tracked: dict) -> list[str]:
    try:
        st = os.stat(_keys_path())
        stamp = (str(_keys_path()), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    except FileNotFoundError:
        stamp = None
    sig = (stamp, tuple(sorted((p, t.get("kid"), t.get("box")) for p, t in tracked.items())))
    if _broken_memo["sig"] != sig:
        broken = []
        for pubid, t in tracked.items():
            kr = _rec_r(t)
            if kr is None or (t.get("box") and box_public(kr[0], kr[1]) != t["box"]):
                broken.append(pubid[:16])
        _broken_memo["sig"], _broken_memo["broken"] = sig, broken
    return list(_broken_memo["broken"])


# lo visto en local de un cebo (canaries._note_local), en la historia del eco; plantillas literales para el catálogo
_LOCAL_TEXT = {"read": lambda: tr("read on {when} UTC"), "touched": lambda: tr("times or permissions changed on {when} "
                                                                                 "UTC"),
               "modified": lambda: tr("modified on {when} UTC"), "gone": lambda: tr("deleted on {when} UTC")}


def _echo_finding(pubid: str, origin: str, net, hs: list[dict], rec: dict) -> dict:
    first, last = hs[0], hs[-1]
    path = label({"pubid": pubid, "kind": rec.get("kind")})   # X4: nunca la ruta en el registro de eventos
    where = _where(last)
    client = last.get("client") or "other"
    ua = f" · {last['ua']}" if last.get("ua") else ""
    local = [e for e in rec.get("local") or [] if isinstance(e, dict)]
    reads = [e for e in local if e.get("what") in _LOCAL_TEXT]
    story = [tr("{bait} planted on {when}", bait=path, when=str(rec.get("planted_at") or "?")[:10])]
    if reads:
        story.append(tr("seen here before: {events}", events="; ".join(
            _LOCAL_TEXT[e["what"]]().format(when=_when(float(e.get("at") or 0)))
            + (tr(" by {who}", who=_printable(e["by"], 80)) if e.get("by") else "") for e in reads[-3:])))
    else:
        story.append(tr("no access to it was seen here: the file may have left in a copy of the disk or a backup; "
                        "check Arx's log (arx log verify)"))
    story.append(tr("used {n} time(s) from {where} between {first} and {last} UTC, with {client}{ua}",
                    n=sum(h.get("n") or 1 for h in hs),
                    where=where, first=_when(first["at"]), last=_when(last["at"]), client=client, ua=ua))
    ip = last.get("ip")
    links, linked_ip = [], None
    if origin in ("outside", "scanner", "self"):
        for addr in list(dict.fromkeys(h["ip"] for h in reversed(hs) if h.get("ip")))[:5]:
            links = _live_links(addr)
            if links:
                linked_ip = addr
                break
    sev = {"outside": "crit", "scanner": "crit", "dns": "high", "self": "high", "trusted": "med"}.get(origin, "high")
    read_near = any(abs(float(e.get("at") or 0) - first["at"]) <= SELF_LOCAL_WINDOW_S for e in reads
                    if e.get("what") in ("read", "touched", "modified"))
    if origin == "self":
        if read_near:
            sev = "low"   # R3: ya avisado como lectura local (con quién la hizo): no otra alerta por lo mismo
            story.append(tr("it came from this server itself, right after a read seen here: the local alert says who"))
        else:
            story.append(tr("it came from this server itself and no read was seen here: an intruder already inside, "
                            "or a tool of yours that copied the file; check who runs secret scanners or backups here"))
        detail = tr("canary used from this server: {path}", path=path)
    elif origin == "trusted":
        story.append(tr("it came from a source you marked as yours (arx canaries trust): a scanner of your backups or "
                        "repositories"))
        detail = tr("canary checked from a source you trust: {path} · {where}", path=path, where=where)
    elif origin == "scanner":
        story.append(tr("a secret scanner checked a copy of the file from outside: an intruder validating stolen "
                        "credentials (it is how most are caught). If it is a scanner of yours, mark its source:  "
                        "sudo arx canaries trust <AS number or network>"))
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
    if origin in ("outside", "scanner", "dns") or (origin == "self" and not read_near):
        story.append(tr("change the real credentials of that account and find how the file left; then:  "
                        "sudo arx canaries rotate"))
    target = {"canary": pubid[:16], "kind": rec.get("kind"), "origin": origin, "uses": sum(h.get("n") or 1 for h in hs)}
    for f, v in (("from_ip", ip), ("asn", last.get("asn")), ("country", last.get("country"))):
        if v is not None:
            target[f] = v   # `from_ip`, no `ip`: nada automático bloquea ni comparte por un eco (doctrina)
    actor = _actor_of(reads, first["at"])
    if actor and origin in ("outside", "scanner", "self", "dns"):
        # decisión 5 + T3: la cuenta que lo leyó aquí desde una sesión de entrada (auditd); si esa sesión se ligó a su
        # origen SSH, la señal es grave en intrusion.py; si no, solo evidencia
        target["user"] = actor["user"]
        if actor.get("origin"):
            target["session_origin"] = actor["origin"]
    return {"sev": sev, "kind": "canary_echo", "detail": detail, "why": " · ".join(story), "target": target,
            "fp_key": f"canary_echo|{pubid[:16]}|{origin}|{net}|{int(first['at'] // EPISODE_GAP_S)}"}


def _actor_of(reads: list[dict], at: float) -> dict | None:
    """Decisión 5 del informe: la cuenta (auid) que leyó ESTE cebo en los 7 días antes del eco, si auditd la vio y no
    es un barrido (un lector que abrió ≥ 3 cebos en < 60 s: un respaldo, un grep) ni un programa de respaldo."""
    cand = [e for e in reads if e.get("what") == "read" and e.get("user") and e.get("ses")
            and 0 <= at - float(e.get("at") or 0) <= 7 * 86400 and not e.get("sweep")]
    return {"user": cand[-1]["user"], "origin": cand[-1].get("origin")} if cand else None


# ── rotar ────────────────────────────────────────────────────────────────────
def rotate(new_key: bool = False, now: float | None = None) -> dict:
    """Época nueva: los cebos de eco intactos se retiran y se plantan otros. Los retirados siguen escuchando un año (lo
    robado antes se usa después), también con `new_key` (H5: cada uno con la llave con que nació); los que no están o
    cambiaron siguen vivos tal cual: su eco sigue abriendo."""
    now = time.time() if now is None else now
    canaries = _canaries()
    homes, rotated, kept = [], 0, 0
    with config.locked(canaries.LOCK):
        st = load()
        cs = canaries._load()
        stay = []
        for c in cs.get("canaries", []):
            if not (isinstance(c, dict) and isinstance(c.get("echo"), dict)):
                stay.append(c)
                continue
            if not _remove_decoy(c):
                stay.append(c)   # cambiado o ya no está: no se borra nada que no sea lo plantado, y sigue escuchando
                kept += 1
                continue
            rotated += 1
            homes.append(c.get("home") or os.path.dirname(c["path"]))
            e = c["echo"]   # X4: su ruta va cifrada en disco (_save)
            st.setdefault("retired", []).append({
                "kid": e.get("kid"), "epoch": e.get("epoch"), "slot": e.get("slot"), "tid": e.get("tid"),
                "pubid": e.get("pubid"), "box": e.get("box"), "path": c["path"], "kind": e.get("kind"),
                "planted_at": c.get("planted_at"), "retired_at": now, "registered_at": e.get("registered_at"),
                "own": e.get("own"),
                "renew_at": e.get("renew_at"), "local": c.get("local") or []})
        cs["canaries"] = stay
        st["retired"] = [r for r in st.get("retired") or [] if now - float(r.get("retired_at") or 0) < RETIRED_KEEP_S]
        st["retired"] = st["retired"][-(MAX_TRACKED - MAX_LIVE):]
        homes += [p.get("home") for p in st.pop("pending", []) or [] if p.get("home")]
        st["epoch"], st["next_slot"] = int(st.get("epoch") or 0) + 1, 0
        canaries._save(cs)
        _save(st)
        fresh = _new_key() if new_key else None
        if new_key:   # X5: sin llave nueva se dice y se avisa (canary_echo_key) hasta que la haya
            st = load()
            if fresh is None:
                st["rotate_failed_at"] = now
            else:
                st.pop("rotate_failed_at", None)
            _save(st)
    plan(sorted({h for h in homes if h}), now)
    return {"rotated": rotated, "kept": kept, "homes": len(set(homes)), "new_key": fresh is not None}


def trust(item: str) -> bool:
    """H16: añade un origen de confianza (un escáner tuyo) a la configuración: «AS123» o un CIDR."""
    s = str(item).strip()
    if not (re.fullmatch(r"(?i)as[0-9]{1,10}", s) or _trust_net(s) is not None):
        return False
    cfg = config.load_config_disk() or {}
    if not isinstance(cfg.get("canaries"), dict):
        cfg["canaries"] = {}
    c = cfg["canaries"]
    lst = [x for x in c.get("trust") or [] if isinstance(x, str)]
    if s not in lst:
        lst.append(s)
    c["trust"] = lst[-64:]
    config.save_config(cfg)
    return True


# ── estado para la CLI ───────────────────────────────────────────────────────
def status_lines(cfg: dict | None = None, now: float | None = None) -> list[str]:
    now = time.time() if now is None else now
    s = settings(cfg if cfg is not None else config.load_config())
    st = load()
    cs = _canaries()._load()
    live = _live(cs)
    lines = [tr("▸ canary echo  {v}", v=tr("on") if s["enabled"] else tr("off (canaries.echo)"))]
    zones = _zones(s, st)
    lines.append(tr("  zone           {z}", z=", ".join(zones) if zones else tr("not published yet: echo baits wait for "
                                                                               "it")))
    lines.append(tr("  echo baits     {n} live · {p} waiting for registration · {r} rotated still listening",
                    n=len(live), p=len(st.get("pending") or []), r=len(st.get("retired") or [])))
    with config.locked(_canaries().LOCK):
        mode = keyring()["mode"]
    lines.append(tr("  key            {m}", m=tr("sealed with this machine's TPM") if mode == "tpm2" else
                    tr("on disk (root only); no TPM here")))
    if st.get("last_sync"):
        lines.append(tr("  last check     {when} UTC · channel serial {serial}", when=_when(float(st["last_sync"])),
                        serial=st.get("feed_serial", "-")))
    from arx.modules import ownecho
    lines += ownecho.lines(st.get("own"), s["own"])
    hits = [h for h in st.get("hits") or [] if now - float(h.get("rx") or 0) <= SEEN_KEEP_S]
    lines.append(tr("  echoes (30 d)  {n}", n=len(hits)))
    for h in hits[-5:]:
        lines.append(f"    {_when(h['at'])}  {h.get('origin')}  {_where(h)}  {h.get('client')}")
    return lines


def tracked_paths() -> list[str]:
    return [c["path"] for c in _live(_canaries()._load())]
