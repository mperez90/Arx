"""Arx · peers — este Arx en la red de Arx por pares (rc11): latido, informes y jurado.

Participar es opcional (`network.participate`, se pregunta en `arx setup`; por defecto no) y exige un proveedor de IA
en este host. Recibir lo que la red aprueba (el canal «red» de `vaccines`) es de todos y no necesita nada de esto.

  · Latido (cada 3 h): la llave del nodo, su llave X25519 (para recibir muestras cifradas) y si tiene IA. La autoridad
    de la red (hoy el NAS) cuenta la antigüedad y lo que ve; el Worker de Cloudflare solo hace de relevo.
  · Informe: tras una intrusión confirmada por reglas (o un `arx blocks share` del operador), la IA de este host mira
    la evidencia y, si no la frena, sale un informe firmado: la dirección, su tipo, las tácticas, una línea de tiempo
    de códigos y el veredicto del sandbox de las muestras. Nada del host: ni nombres, ni cuentas, ni rutas, ni texto.
  · Jurado: si la autoridad sortea a este host, mira SU historia (nunca contacta la dirección ni abre URLs): intentos
    de inicio de sesión de esa IP (TCP establecido), una intrusión de esa IP aquí, un bloqueo propio, y las muestras
    con su sandbox aislado. Su modelo solo puede frenar. Cupo diario (`network.max_reviews_day`) y tope de gasto.

Especificación: DevelopDocs/diseno-red-pares-rc11.md.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from arx import __version__, config, consensus, jury, relaylog, sealbox
from arx.i18n import tr
from arx.textio import textlines

WORKER_URL = "https://telemetry.adsyslabs.com/network/v1"
PANELS_URL = "https://telemetry.adsyslabs.com/vaccines/network-panels.json"
BEAT_EVERY_S = 3 * 3600
PANELS_EVERY_S = 3600
SEND_RETRY_S = 1800
MAX_REVIEWS_DAY = 10
SHARE = ("off", "elf", "all")
EVIDENCE_DAYS = 30
VETO_MIN_AGE_S = 7 * 86400
MAX_OUTBOX = 50
TIMEOUT_S = 20
MAX_RESPONSE = 6 * 1024 * 1024
AUTH_KINDS = frozenset({"auth_bruteforce", "credential_guessed"})
BLOCK_KINDS = frozenset({"auth_bruteforce", "credential_guessed", "intrusion"})   # fuerza bruta o intrusión
_CLS_CODE = {"access": "access", "exec": "exec", "persist": "persist", "privesc": "privesc", "evasion": "evasion",
             "impact": "impact", "discovery": "discovery", "c2": "c2_contact"}   # c2: 0.1.2 · cobertura-red
_lock = threading.Lock()


# ── configuración y estado ───────────────────────────────────────────────────
def settings(cfg: dict | None) -> dict:
    n = (cfg or {}).get("network") if isinstance((cfg or {}).get("network"), dict) else {}
    try:
        quota = max(0, min(100, int(n.get("max_reviews_day", MAX_REVIEWS_DAY))))
    except (TypeError, ValueError):
        quota = MAX_REVIEWS_DAY
    return {"participate": n.get("participate") is True, "max_reviews_day": quota,
            "attest": "off" if n.get("attest") == "off" else "auto",
            "share_samples": n.get("share_samples") if n.get("share_samples") in SHARE else "elf",
            "worker": str(n.get("worker_url") or WORKER_URL).rstrip("/"),
            "panels_url": str(n.get("panels_url") or PANELS_URL),
            "net": n.get("net") if n.get("net") in jury.NETS else "prod"}


def _state_path():
    return config.state_dir() / "network_peer.json"


def _load() -> dict:
    st = config.read_json(_state_path(), {})
    return st if isinstance(st, dict) else {}


def _save(st: dict) -> None:
    config.write_json(_state_path(), st)


def _x_path():
    return config.state_dir() / "node.x25519"


def x25519_secret() -> bytes:
    """La llave X25519 del nodo (para que le envuelvan muestras): se crea una vez (0600) y no sale del host. Si la tiene el
    gate, solo la lee él."""
    from arx.modules import gatesign
    gatesign.only_here()
    return config.secret_once(_x_path())


def identity() -> dict:
    """The node's identity: its public keys. 0.1.2 (gatesign): the node key is not read here (the gate signs:
    consensus.node_seal), and with the keys in the gate neither is the X25519 one (it opens the wraps: _unwrap);
    `secret` and, then, `x_secret` are None."""
    from arx.modules import gatesign
    if gatesign.held():
        return {"secret": None, "node": consensus.node_public(), "x_secret": None,
                "x25519": gatesign.pubs()[gatesign.X25519]}
    xs = x25519_secret()
    return {"secret": None, "node": consensus.node_public(), "x_secret": xs,
            "x25519": sealbox.x25519(xs, sealbox.BASE).hex()}


def _unwrap(ident: dict, wrap: dict, net: str, case_id: str, sha: str) -> bytes:
    """The content key of a sample wrapped for this node: here with its X25519 key, or by the gate that holds it."""
    if ident.get("x_secret"):
        return sealbox.unwrap_key(wrap, ident["x_secret"], net, case_id, sha, ident["node"])
    from arx.modules import gatesign
    return gatesign.unwrap_key(wrap, net, case_id, sha)


# ── transporte ───────────────────────────────────────────────────────────────
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Un sobre firmado va al Worker configurado y a nadie más: una redirección no se sigue."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


def _url_ok(url: str) -> bool:
    """https a cualquier sitio, o http solo al 127.0.0.1 de verdad (el Worker local de pruebas). Se mira el host ya
    separado: «http://127.0.0.1.evil…» o «http://127.0.0.1@evil…» empiezan igual y van a otro sitio en claro."""
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
    except ValueError:
        return False
    if u.username is not None or u.password is not None or not host:
        return False
    return u.scheme == "https" or (u.scheme == "http" and host == "127.0.0.1")


def _http_post(url: str, body: dict, timeout: int = TIMEOUT_S) -> tuple[int, dict]:
    if not _url_ok(url):
        raise ValueError("the network URL must be https")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"})
    try:
        with _NO_REDIRECT.open(req, timeout=timeout) as r:  # URL de configuración (https); sin redirecciones
            raw, status = r.read(MAX_RESPONSE + 1), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(65536), e.code
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    try:
        out = json.loads(raw or b"{}")
    except ValueError:
        out = {}
    return status, out if isinstance(out, dict) else {}


def _http_get(url: str, timeout: int = TIMEOUT_S) -> bytes:
    if not _url_ok(url):
        raise ValueError("the network URL must be https")
    req = urllib.request.Request(url, headers={"User-Agent": f"arx/{__version__}"})
    with _NO_REDIRECT.open(req, timeout=timeout) as r:  # lo que se configuró y nada más: sin redirecciones
        raw = r.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    return raw


def _send(s: dict, ident: dict, path: str, obj: dict, post=None) -> tuple[int, dict]:
    """Un sobre firmado al Worker: {node, payload, sig}."""
    body = {"node": ident["node"], **(consensus.seal(obj, ident["secret"]) if ident.get("secret")
                                      else consensus.node_seal(obj))}
    return (post or _http_post)(f"{s['worker']}/{path}", body)


MAX_ENVELOPE = 16 * 1024   # lo que el Worker lee de una petición


def _fits(ident: dict, obj: dict) -> dict:
    """El latido, dentro de lo que el Worker lee: si con todo no cabe, los tickets esperan al siguiente y, si aún no
    basta, también la prueba de identidad."""
    def size() -> int:   # {node, payload en base64, sig}, como sale de `_send`
        return len(json.dumps({"node": ident["node"], "payload": "", "sig": "0" * 128})) \
            + 4 * -(-len(consensus.canonical(obj)) // 3)
    for part in ("tickets", "attest"):
        if size() <= MAX_ENVELOPE:
            break
        obj = {k: v for k, v in obj.items() if k != part}
    return obj


# ── nodo verificado (rc12) ───────────────────────────────────────────────────
ATTEST_PROBE_S = 86400   # sin proveedor que firme (Hetzner, un servidor propio): se vuelve a mirar una vez al día


ATTEST_B64_MAX = 11_500  # lo que cabe en un latido con todo lo demás menos los tickets (`_fits`)


def _note_attest_key(st: dict, doc: dict, node: str = "") -> None:
    """La llave X25519 de la autoridad para la prueba de instancia y, desde 0.1.3, qué otras pruebas admite, de qué
    regiones de Oracle pide las raíces y el reto del TPM de este nodo: solo del índice firmado de los paneles."""
    from arx import attest_x509
    if not isinstance(doc, dict):
        return
    key = doc.get("attest_x25519")
    if _is_hex64(key):
        st["attest_key"] = key
    said, regions, ek = doc.get("attest_more"), doc.get("oci_roots_want"), doc.get("ek")
    more = [p for p in attest_x509.PROVIDERS if isinstance(said, list) and p in said]
    if more != (st.get("attest_more") or []):
        st["attest_more"] = more
        st.pop("attest_probe_at", None)                       # hay más con qué probar: se vuelve a mirar ya
    st["attest_oci"] = [r for r in regions if isinstance(r, str) and r in attest_x509.OCI_REGIONS] \
        if isinstance(regions, list) else []
    mine = ek.get(node) if isinstance(ek, dict) else None
    if isinstance(mine, dict) and all(isinstance(mine.get(k), str) and len(mine[k]) <= 1024 for k in ("id", "b", "s")):
        st["attest_ek"] = {k: mine[k] for k in ("id", "b", "s")}


def _sealed_proof(key: str, att: dict, aad: bytes) -> str | None:
    """La prueba cifrada para la autoridad, en base64. Si no cabe en un latido, sin lo que se puede dejar para otro (las
    peticiones de raíces) o sin lo que la autoridad puede buscar por su cuenta (los certificados intermedios)."""
    from arx import attest_x509
    for drop in ((), ("q",), ("q", "ch")):
        body = {k: v for k, v in att.items() if k not in drop}
        try:
            blob = sealbox.seal_to(bytes.fromhex(key), attest_x509.pack(body) if att["p"] in attest_x509.PROVIDERS
                                   else json.dumps(body, separators=(",", ":")).encode(), aad)
        except ValueError:
            continue
        text = base64.b64encode(blob).decode("ascii")
        if len(text) <= ATTEST_B64_MAX:
            return text
    return None


def _attestation(s: dict, ident: dict, at: int, fetch_att=None) -> str | None:
    """La prueba de instancia de esta máquina (cloudid), cifrada para la autoridad y atada a este latido; None si no
    hay llave de la autoridad, si está apagado o si el proveedor no firma. Nunca lanza."""
    if s["attest"] == "off":
        return None
    st = _load()
    key = st.get("attest_key")
    if not _is_hex64(key):
        return None
    want = {"kinds": st.get("attest_more") or [], "oci": st.get("attest_oci") or [], "ek": st.get("attest_ek"),
            "memo": dict(st.get("attest_memo") or {})}
    if st.get("attest_provider") == "none" and 0 <= at - float(st.get("attest_probe_at") or 0) < ATTEST_PROBE_S:
        return None
    try:
        from arx.modules import cloudid
        if fetch_att:
            att = fetch_att(s["net"], ident["node"], st.get("attest_provider"))
        else:
            att = cloudid.fetch(s["net"], ident["node"], st.get("attest_provider"), at=at, want=want)
    except Exception:  # noqa: BLE001 - la prueba suma; sin ella, el latido sale igual
        att = None
    with _lock:
        cur = _load()
        cur["attest_provider"] = att["p"] if isinstance(att, dict) and att.get("p") in jury.VERIFIED else "none"
        cur["attest_probe_at"] = at
        cur["attest_memo"] = want["memo"]
        _save(cur)
    if not isinstance(att, dict):
        return None
    from arx import attest
    return _sealed_proof(key, att, attest.attest_aad(s["net"], ident["node"], at))


# ── latido ───────────────────────────────────────────────────────────────────
def beat(cfg: dict | None, post=None, now: float | None = None, ai: bool | None = None, fetch_att=None) -> dict:
    from arx.ai import peerreview
    s = settings(cfg)
    now = time.time() if now is None else now
    ident = identity()
    has_ai = peerreview.ai_ready(cfg) if ai is None else ai
    obj = {"ctx": "arx-beat-v1", "net": s["net"], "at": int(now), "node": ident["node"], "x25519": ident["x25519"],
           "ai": bool(has_ai), "participate": s["participate"], "version": str(__version__)[:32]}
    if s["participate"]:   # 0.1.2 · lim-confianza (L3-3): el compromiso de las series que ve este host (beaconstats)
        try:
            from arx.modules import beacon
            root = beacon.obs_commit(ident.get("secret"), int(now))
        except Exception:  # noqa: BLE001 - el latido sale igual sin compromiso
            root = None
        if root:
            obj["obs"] = root
    sealed = _attestation(s, ident, int(now), fetch_att)
    if sealed:
        obj["attest"] = sealed
    try:   # 0.1.2 · canarios (R1): tickets ciegos para dar de alta cebos con eco sin prueba de trabajo
        from arx.modules import canaryecho
        tickets = canaryecho.ticket_requests(now)
        if tickets:
            obj["tickets"] = tickets
    except Exception:  # noqa: BLE001 - el latido sale igual
        pass
    try:   # 0.1.3: la última cabeza que conoce del registro de la red; la autoridad la compara con la suya
        tip = relaylog.tip()
        if tip:
            obj["log"] = tip
    except Exception:  # noqa: BLE001 - el latido sale igual
        pass
    status, out = _send(s, ident, "beat", _fits(ident, obj), post)
    if 200 <= status < 300:
        try:
            relaylog.note_head(out.get("log"), s["net"], now)
        except Exception:  # noqa: BLE001 - la cabeza vuelve a venir en el latido siguiente
            pass
    with _lock:
        st = _load()
        st["last_beat_try"] = now
        if 200 <= status < 300:
            st["last_beat"] = now
        elif status == 401 and isinstance(out.get("server_time"), (int, float)):
            st["clock_skew_s"] = int(now - out["server_time"])
        _save(st)
    return {"ok": 200 <= status < 300, "status": status}


# ── los paneles publicados por la autoridad ──────────────────────────────────
def open_panels(raw: bytes, s: dict, master: str, now: datetime) -> tuple[dict | None, str]:
    """El documento de paneles si la cadena (maestra → llave «red» → paneles) es buena y no es más viejo que el
    último visto; si no, (None, por qué)."""
    from arx.modules import vaccines
    try:
        outer = json.loads(raw)
    except ValueError:
        return None, "json"
    if not isinstance(outer, dict):
        return None, "json"
    vst = vaccines._load()
    st = _load()
    probe = {"network_revoked": vst.get("network_revoked") or [],
             "network_delegation_serial": st.get("panels_delegation_serial", 0)}
    d, why = vaccines._delegated(outer, master, probe, now, "network-delegation", "network_key", "network_revoked",
                                 "network_delegation_serial", vaccines.NETWORK_MAX_DELEGATION_DAYS,
                                 tr("network key revoked by ASL"))
    if not d or d.get("net") != s["net"]:
        return None, why or tr("invalid delegation signature")
    doc = consensus.unseal(outer.get("panels") or {}, d["network_key"])
    if not doc or doc.get("ctx") != "arx-panels-v1" or doc.get("kind") != "network-panels" \
            or doc.get("net") != s["net"] or type(doc.get("serial")) is not int or not _index_ok(doc):
        return None, tr("invalid signature: discarded unopened")
    if doc["serial"] < st.get("panels_serial", 0):
        return None, tr("package older than the one applied: possible replay attack")
    second = relaylog.check(outer, "network-panels.json", "panels", d, master, s["net"], vst, now)   # la del relevo
    if not second.ok:
        return None, second.why
    return {**doc, "_delegation_serial": d["serial"], "_left_out": second.leaves_out}, ""


# ── las páginas de los paneles (rc11b) ───────────────────────────────────────
# El índice firmado lleva el sha256 de cada página; un caso va en la página de cada jurado y en la de su case_id, así
# que este host solo baja la de su llave y las de los case_id de sus informes enviados (y nadie sabe cuáles mira).
PAGES_RETRY_S = 300   # una página a medio actualizar (el relevo guarda 60 s en memoria): se reintenta pronto


def _is_hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _index_ok(doc: dict) -> bool:
    b, pages = doc.get("buckets"), doc.get("pages")
    return type(b) is int and b in jury.BUCKETS and isinstance(pages, list) \
        and len(pages) == b and all(_is_hex64(h) for h in pages)


def page_url(panels_url: str, b: int) -> str:
    """network-panels.json → network-panels-<b+1>.json, en el mismo sitio que el índice configurado."""
    base = panels_url[:-len(".json")] if panels_url.endswith(".json") else panels_url
    return f"{base}-{b + 1}.json"


def open_pages(doc: dict, wanted: list[str], s: dict, fetch) -> tuple[list | None, str]:
    """Los paneles de las páginas que tocan a `wanted` (llaves y case_id), cada página bajada una vez y comprobada
    frente al índice; un caso que sale en dos páginas, una vez. Si una sola falla, (None, por qué): nada a medias."""
    n = doc["buckets"]
    panels, seen = [], set()
    for b in sorted({jury.bucket(h, n) for h in wanted if _is_hex64(h)}):
        try:
            raw = fetch(page_url(s["panels_url"], b))
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            return None, f"page {b + 1} unavailable"
        if not isinstance(raw, (bytes, bytearray)) or hashlib.sha256(raw).hexdigest() != doc["pages"][b]:
            return None, f"page {b + 1} does not match its index"
        try:
            page = json.loads(raw)
        except ValueError:
            page = None
        if not isinstance(page, dict) or page.get("ctx") != "arx-panels-page-v1" or page.get("net") != s["net"] \
                or type(page.get("serial")) is not int or page["serial"] != doc["serial"] \
                or type(page.get("bucket")) is not int or page["bucket"] != b \
                or type(page.get("buckets")) is not int or page["buckets"] != n \
                or not isinstance(page.get("panels"), list):
            return None, f"page {b + 1} does not match its index"
        for p in page["panels"]:
            cid = p.get("case_id") if isinstance(p, dict) else None
            if isinstance(cid, str):
                if cid in seen:
                    continue
                seen.add(cid)
            panels.append(p)   # lo que no tenga forma de panel lo descarta _panel_ok
    return panels, ""


def _panel_ok(p) -> bool:
    return isinstance(p, dict) and all(isinstance(p.get(k), str) for k in ("case_id", "pool_root", "randomness")) \
        and isinstance(p.get("panel"), list) and isinstance(p.get("target"), dict) and type(p.get("round")) is int \
        and type(p.get("deadline")) is int and type(p.get("n")) is int


# ── lo que sabe este host de una IP (solo lectura, nunca la contacta) ────────
def _incidents(since_iso: str) -> list[dict]:
    from arx.modules import response
    try:
        path = response._incidents_path()
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > 32 * 1024 * 1024:   # lo de los últimos 30 días está al final
                f.seek(size - 32 * 1024 * 1024)
                f.readline()
            lines = textlines(f.read().decode("utf-8", "replace"))
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and str(e.get("at") or "") >= since_iso:
            out.append(e)
    return out


def _ips_of(target) -> set[str]:
    if not isinstance(target, dict):
        return set()
    ips = {str(target.get("ip"))} if target.get("ip") else set()
    if isinstance(target.get("ips"), list):
        ips |= {str(x) for x in target["ips"]}
    return ips


def local_knowledge(ip: str, now: float | None = None) -> dict:
    """Lo que ESTE host vio de `ip` en los últimos 30 días, por canales que no se falsifican con la IP de otro."""
    from arx.modules import baseline, intrusion, response, sensors
    now = time.time() if now is None else now
    since = datetime.fromtimestamp(now - EVIDENCE_DAYS * 86400, timezone.utc).isoformat(timespec="seconds")
    out = {"auth_attempts": 0, "intrusion_actor": False, "blocked_here": 0, "flagged": False, "legit_since": None}
    for e in _incidents(since):
        kind = e.get("finding_kind") or e.get("kind")
        if ip not in _ips_of(e.get("target")):
            continue
        if kind in AUTH_KINDS:
            out["auth_attempts"] += 1
            out["flagged"] = True
        elif kind == "intrusion":
            out["intrusion_actor"] = True
            out["flagged"] = True
    try:
        actors = (intrusion.load() or {}).get("actors") or {}
        if any(ip in (a.get("ips") or []) for a in actors.values() if isinstance(a, dict)):
            out["intrusion_actor"] = out["flagged"] = True
    except Exception:  # noqa: BLE001
        pass
    try:
        blocks = list(response._load_blocks()) + list(config.read_json(response._permanent_path(), []) or [])
    except Exception:  # noqa: BLE001
        blocks = []
    # lo que alguien decidió bloquear (una persona, o la IA que opera) no es algo que este host viera: su huella lo dice,
    # también en los permanentes. Lo que esa dirección hiciera aquí ya cuenta por sus incidentes
    decided = {response.fingerprint({"fp_key": f"{who}|{ip}"}) for who in ("operator_block", "ai_block")}
    for b in blocks:
        rv = b.get("revert") if isinstance(b, dict) and isinstance(b.get("revert"), dict) else {}
        if not isinstance(b, dict) or b.get("kind") not in BLOCK_KINDS or b.get("fp") in decided:
            continue   # nunca los de las vacunas (circular)
        # solo esa IP exacta: un bloqueo de red (/24) confirmaría a los vecinos inocentes de esa red, y los que
        # atacaron ya tienen su bloqueo exacto y sus incidentes (revisión de la pista Q, HZ#5)
        if str(rv.get("ip") or "") == ip:
            out["blocked_here"] += 1
            out["flagged"] = True
    try:   # ¿la aprendió este host como origen legítimo, y desde cuándo entra de verdad desde ahí?
        sets = (baseline.load() or {}).get("sets") or {}
        # solo esa IP exacta, aprendida como origen de un inicio de sesión: una red de service_logins no vale (una red
        # amplia dejaría vetar a atacantes ajenos que caen dentro)
        learned = any(str(x).rsplit("@", 1)[-1] == ip for x in sets.get("login_users") or {})
        # desde su primer acceso aceptado, no desde que se selló la base: una IP aceptada ayer (`arx accept` de un
        # acceso nuevo tras sellar) no es «de siempre» (HZ#2 de la RV de D)
        if learned:
            out["legit_since"] = sensors.first_accepted_login(ip)
    except Exception:  # noqa: BLE001
        pass
    return out


def sample_known_here(sha: str) -> bool:
    from arx.modules import response, vaccines
    try:
        if any(q.get("sha256") == sha for q in response.list_quarantine()):
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        return sha in (vaccines._active().get("sha") or {})
    except Exception:  # noqa: BLE001
        return False


# ── el jurado ────────────────────────────────────────────────────────────────
def _reviews_today(st: dict, now: float) -> int:
    return int((st.get("reviews_day") or {}).get(time.strftime("%Y-%m-%d", time.gmtime(now)), 0))


def review(cfg: dict | None, panel: dict, ident: dict, post=None, now: float | None = None, judge=None,
           analyze=None) -> dict | None:
    """El voto de este host sobre un caso de su panel (ya firmado y enviado), o None si no pudo revisarlo."""
    from arx.ai import peerreview
    from arx.modules import sandbox
    s = settings(cfg)
    now = time.time() if now is None else now
    judge = judge or (lambda facts: peerreview.judge(cfg, "juror", facts))
    analyze = analyze or sandbox.analyze_isolated
    req = {"ctx": "arx-req-v1", "net": s["net"], "at": int(now), "node": ident["node"], "path": "/network/v1/case",
           "case_id": panel["case_id"]}
    status, case = _send(s, ident, "case", req, post)
    rep = case.get("report") if 200 <= status < 300 and isinstance(case.get("report"), dict) else None
    if not rep:
        return None
    try:
        payload = base64.b64decode(str(rep.get("payload")), validate=True)
    except ValueError:
        return None
    if jury.case_id(payload) != panel["case_id"] or hashlib.sha256(payload).hexdigest() != panel.get("report_hash"):
        return None   # el Worker no puede cambiar el informe: lo ata el panel que firmó la autoridad
    body = consensus.unseal(rep, str(rep.get("node") or ""))
    if body is None or jury.report_problem(body, s["net"]) or body.get("target") != panel["target"] \
            or body.get("node") == ident["node"]:
        return None
    if body.get("kind") == "beacon":   # 0.1.2 · cobertura-red (06-idea C): el jurado de latidos
        from arx.modules import beacon
        return beacon.review(s, ident, panel, body, post, now, judge)
    ip = body["target"]["value"]
    know = local_knowledge(ip, now)
    signals, sandbox_out = set(), []
    announced = {x["sha256"] for x in body.get("samples") or []}
    for smp in case.get("samples") if isinstance(case.get("samples"), list) else []:
        sha = smp.get("sha256") if isinstance(smp, dict) else None
        if sha not in announced or not isinstance(smp.get("wrap"), dict) or len(sandbox_out) >= jury.MAX_SAMPLES:
            continue
        try:
            key = _unwrap(ident, smp["wrap"], s["net"], panel["case_id"], sha)
            data = sealbox.decrypt_sample(key, base64.b64decode(str(smp.get("blob")), validate=True), s["net"],
                                          panel["case_id"], sha)
        except ValueError:
            continue
        res = analyze(data)
        verdict = res.get("verdict") if res.get("verdict") in jury.SAMPLE_VERDICTS else "unknown"
        sandbox_out.append({"sha256": sha, "verdict": verdict})
        if verdict == "malicious":
            signals.add("sample_malicious")
    for sha in announced:
        if sample_known_here(sha):
            signals.add("sample_known_here")
    if know["auth_attempts"]:
        signals.add("auth_attempts")
    if know["intrusion_actor"]:
        signals.add("intrusion_actor")
    if know["blocked_here"]:
        signals.add("blocked_here")
    at = int(body["at"])
    llm = "none"
    if know["legit_since"] and know["legit_since"] <= at - VETO_MIN_AGE_S and not know["flagged"]:
        verdict = "veto"
        signals = {"legit_established_login"}
    elif signals & jury.CONFIRMING:
        facts = {"target_kind": body["kind"], "tactics": sorted(t for t in body["tactics"]
                                                                 if t in jury.TACTICS or t in jury.TECHNIQUES),
                 "this_server": {"auth_attempts_30d": know["auth_attempts"], "blocked_here_30d": know["blocked_here"],
                                 "intrusion_from_it": know["intrusion_actor"]},
                 "samples_this_server_analyzed": [{"verdict": x["verdict"]} for x in sandbox_out]}
        res = judge(facts) or {}
        llm = res.get("verdict") if res.get("verdict") in jury.LLM_VERDICTS else "none"
        verdict = "confirm" if llm == "confirm" else "insufficient"
    else:
        verdict = "insufficient"
    vote = jury.vote_body(s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                          ident["node"], verdict, sorted(signals), sandbox_out, llm, int(now))
    if jury.vote_problem(vote, s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                         ident["node"]):
        return None
    status, _ = _send(s, ident, "vote", vote, post)
    return vote if 200 <= status < 300 else None


# ── informar ─────────────────────────────────────────────────────────────────
def consider(block: dict, by: str) -> bool:
    """Un bloqueo que quizá merece informe (intrusión confirmada o el operador lo pidió). Solo lo apunta: la IA y la
    red van en el hilo de la red, nunca en la contención."""
    from arx.modules import netreport
    cfg = config.load_config() or {}
    if not settings(cfg)["participate"]:
        return False
    rep = netreport.build(block)
    if not rep or rep.get("kind") == "network" or not rep.get("ip"):
        return False
    with _lock:
        st = _load()
        out = st.setdefault("outbox", {})
        cur = out.get(rep["ip"])
        if cur and time.time() - float(cur.get("at") or 0) < 7 * 86400:
            return False
        out[rep["ip"]] = {"state": "candidate", "at": time.time(), "by": str(by)[:20], "block": {
            k: block.get(k) for k in ("kind", "group", "origin_of", "revert", "applied_at", "fp", "bfp")}}
        while len(out) > MAX_OUTBOX:
            del out[min(out, key=lambda k: float(out[k].get("at") or 0))]
        _save(st)
    return True


def _timeline(block: dict, kind: str, ip: str, now: float) -> tuple[list[dict], list[str], bool]:
    """(línea de tiempo de códigos, tácticas extra, ¿confirmada por reglas?) de un bloqueo."""
    from arx.modules import intrusion
    group = str(block.get("group") or "")
    counts, first = {}, {}
    tactics: set[str] = set()
    confirmed = False
    if group.startswith("intrusion:"):
        actor = ((intrusion.load() or {}).get("actors") or {}).get(group.split(":", 1)[1]) or {}
        # toda la historia: al contener, lo visto pasa a «history» y «signals» vuelve a empezar. Leyendo solo
        # «signals», cada intrusión contenida salía con lo visto DESPUÉS de contenerla (lab rc11: `persist ×3` sin el
        # acceso ni el ejecutable) y la IA del host la retenía por débil. Una señal vista dos veces cuenta una
        sigs, fps = [], set()
        for sg in [*(actor.get("history") or []), *(actor.get("signals") or [])] \
                if isinstance(actor.get("history") or [], list) and isinstance(actor.get("signals") or [], list) else []:
            # un fp que no es texto es estado dañado: esa señal fuera (en el conjunto lanzaría TypeError)
            if not isinstance(sg, dict) or not isinstance(sg.get("fp") or "", str) or (sg.get("fp") and sg["fp"] in fps):
                continue
            fps.add(sg.get("fp"))
            sigs.append(sg)
        # la historia de quien entró empieza en su acceso: lo de esa cuenta de antes (un administrador, el alta de la
        # cuenta) no es suyo y, delante del acceso, hace incoherente la historia para la IA (lab rc11: «persist» 11 min
        # antes del login). Sin un acceso en la historia (una web, una caza retroactiva), nada se recorta
        starts = [consensus._parse(sg.get("at")) for sg in sigs if sg.get("cls") == "access"]
        start = min((t for t in starts if t), default=None)
        if start:
            sigs = [sg for sg in sigs if (consensus._parse(sg.get("at")) or start) >= start]
        # un bloqueo con grupo «intrusion:» solo lo crea la contención de una intrusión que confirmaron las reglas
        confirmed = True
        if not sigs:   # la historia del actor ya salió de su ventana (24 h): queda lo que el bloqueo prueba
            counts["access"], first["access"] = 1, 0
        try:
            tactics |= set(intrusion.score(sigs)[1])
        except Exception:  # noqa: BLE001
            pass
        t0 = min((consensus._parse(sg.get("at")) for sg in sigs if consensus._parse(sg.get("at"))), default=None)
        for sg in sigs:
            code = "c2_contact" if sg.get("kind") == "reverse_shell" else \
                "bruteforce" if sg.get("kind") in AUTH_KINDS else _CLS_CODE.get(str(sg.get("cls")))
            at = consensus._parse(sg.get("at"))
            if not code:
                continue
            counts[code] = counts.get(code, 0) + 1
            if at and t0:
                first[code] = min(first.get(code, 10**9), int((at - t0).total_seconds()))
    auth = sum(1 for e in _incidents(datetime.fromtimestamp(now - EVIDENCE_DAYS * 86400, timezone.utc)
                                     .isoformat(timespec="seconds"))
               if (e.get("finding_kind") or e.get("kind")) in AUTH_KINDS and ip in _ips_of(e.get("target")))
    if auth:
        counts["bruteforce"] = counts.get("bruteforce", 0) + auth
        first.setdefault("bruteforce", 0)
    if kind == "c2":
        counts.setdefault("c2_contact", 1)
        first.setdefault("c2_contact", 0)
    tl = [{"code": c, "n": min(n, 1_000_000), "dt": max(0, min(first.get(c, 0), 30 * 86400))}
          for c, n in sorted(counts.items(), key=lambda kv: first.get(kv[0], 0))][:jury.MAX_TIMELINE]
    return tl, sorted(tactics), confirmed


def _sample_candidates(block: dict, share: str):
    """(entrada de cuarentena, bytes, tipo) de lo que podría viajar, sin analizar nada: de la cuarentena de ESA
    intrusión, y por defecto solo binarios ELF (un script infectado puede llevar contraseñas del cliente)."""
    from arx.modules import response
    group = str(block.get("group") or "")
    if share == "off" or not group.startswith("intrusion:"):
        return
    try:
        items = [q for q in response.list_quarantine() if q.get("bfp") == group]
    except Exception:  # noqa: BLE001
        return
    for q in items:
        path = config.state_dir() / "vault" / str(q.get("id") or "")
        try:
            if os.path.getsize(path) > sealbox.MAX_SAMPLE:
                continue
            with open(path, "rb") as f:
                data = f.read(sealbox.MAX_SAMPLE + 1)
        except OSError:
            continue
        typ = "elf" if data[:4] == b"\x7fELF" else "script" if data[:2] == b"#!" else "other"
        if typ == "other" or (typ == "script" and share != "all"):
            continue
        yield q, data, typ


def _samples(block: dict, share: str, analyze) -> list[dict]:
    """Las muestras que pueden viajar: las candidatas que su sandbox da por maliciosas."""
    out = []
    for q, data, typ in _sample_candidates(block, share):
        if len(out) >= jury.MAX_SAMPLES:
            break
        res = analyze(data)
        if res.get("verdict") != "malicious":
            continue
        out.append({"sha256": hashlib.sha256(data).hexdigest(), "type": typ, "size": len(data),
                    "verdict": "malicious", "_qid": str(q.get("id"))})
    return out


def prepare(cfg: dict | None, entry: dict, ident: dict, now: float | None = None, judge=None,
            analyze=None) -> tuple[dict | None, list[dict], str]:
    """(informe firmable, muestras con su referencia, por qué no) de una entrada de la bandeja de salida."""
    from arx.ai import peerreview
    from arx.modules import netreport, sandbox
    s = settings(cfg)
    now = time.time() if now is None else now
    judge = judge or (lambda facts: peerreview.judge(cfg, "reporter", facts))
    if entry.get("beacon"):   # 0.1.2 · cobertura-red (06-idea C): un latido, sin bloqueo detrás
        from arx.modules import beacon
        return beacon.prepare_report(cfg, entry, ident, now, judge)
    block = entry.get("block") or {}
    rep = netreport.build(block)
    if not rep or not rep.get("ip"):
        return None, [], "not shareable"
    kind = "c2" if rep["kind"] == "c2" else "repeat" if rep.get("reason") == "repeat_offender" else "origin"
    tl, extra_tactics, confirmed = _timeline(block, kind, rep["ip"], now)
    if not tl:
        return None, [], "no evidence"
    samples = _samples(block, s["share_samples"], analyze or sandbox.analyze_isolated)
    tactics = sorted({t for t in list(rep.get("tactics") or []) + extra_tactics
                      if t in jury.TACTICS or t in jury.TECHNIQUES})[:12]
    # la confianza la calcula el código: lo confirmado por reglas pesa; el reincidente, por sus golpes
    strikes = next((e["n"] for e in tl if e["code"] == "bruteforce"), 0)
    confidence = 90 if confirmed or kind == "c2" else 80 if strikes >= 20 else 60
    if confidence < jury.REPORT_MIN_CONFIDENCE:
        return None, [], "not enough evidence on this host"
    res = judge({"target_kind": kind, "tactics": tactics, "timeline": tl, "confirmed_by_rules": confirmed,
                 "samples": [{"type": x["type"], "verdict": x["verdict"]} for x in samples]}) or {}
    if res.get("verdict") != "confirm":
        return None, [], "the AI on this host held it back" if res.get("verdict") == "insufficient" \
            else "no AI answer"
    obj = {"ctx": "arx-report-v1", "net": s["net"], "node": ident["node"], "at": int(now),
           "target": {"type": "ip", "value": rep["ip"]}, "kind": kind, "tactics": tactics, "timeline": tl,
           "samples": [{k: x[k] for k in ("sha256", "type", "size", "verdict")} for x in samples],
           "ai": {"verdict": "confirm", "confidence": confidence}}
    why = jury.report_problem(obj, s["net"])
    return (None, [], f"malformed: {why}") if why else (obj, samples, "")


def _upload_samples(s: dict, ident: dict, entry: dict, panel: dict, post=None) -> int:
    sent = 0
    done = set(entry.get("samples_sent") or [])
    for smp in entry.get("samples") or []:
        if smp["sha256"] in done:
            continue
        path = config.state_dir() / "vault" / smp["_qid"]
        try:
            with open(path, "rb") as f:
                data = f.read(sealbox.MAX_SAMPLE + 1)
        except OSError:
            continue
        if hashlib.sha256(data).hexdigest() != smp["sha256"]:
            continue
        key, blob, sha = sealbox.encrypt_sample(data, s["net"], panel["case_id"])
        wraps = {}
        for j in panel["panel"]:
            if isinstance(j, dict) and isinstance(j.get("node"), str) and isinstance(j.get("x25519"), str):
                try:
                    wraps[j["node"]] = sealbox.wrap_key(key, s["net"], panel["case_id"], sha, j["node"], j["x25519"])
                except ValueError:
                    continue
        obj = {"ctx": "arx-samples-v1", "net": s["net"], "at": int(time.time()), "node": ident["node"],
               "case_id": panel["case_id"], "sha256": sha, "blob": base64.b64encode(blob).decode(), "wraps": wraps}
        status, _ = _send(s, ident, "samples", obj, post)
        if 200 <= status < 300:
            done.add(sha)
            sent += 1
    entry["samples_sent"] = sorted(done)
    return sent


# ── el ciclo del hilo de la red ──────────────────────────────────────────────
_running = threading.Event()
MAX_MISMATCHES = 3   # respuestas con otro case_id antes de dejar de gastar IA en ese informe


def _relay_has(s: dict, ident: dict, cid: str, post, now: float) -> bool:
    """¿Guarda el relevo, bajo `cid`, el informe que firmó este host?"""
    req = {"ctx": "arx-req-v1", "net": s["net"], "at": int(now), "node": ident["node"], "path": "/network/v1/case",
           "case_id": cid}
    status, case = _send(s, ident, "case", req, post)
    rep = case.get("report") if 200 <= status < 300 and isinstance(case.get("report"), dict) else None
    try:
        payload = base64.b64decode(str((rep or {}).get("payload")), validate=True) if rep else b""
    except ValueError:
        return False
    return bool(payload) and jury.case_id(payload) == cid and rep.get("node") == ident["node"] \
        and consensus.unseal(rep, ident["node"]) is not None


def due(cfg: dict | None, now: float | None = None) -> bool:
    s = settings(cfg)
    if not s["participate"] or _running.is_set():
        return False
    now = time.time() if now is None else now
    st = _load()
    return now - float(st.get("last_beat_try") or 0) >= BEAT_EVERY_S \
        or now - float(st.get("last_panels") or 0) >= PANELS_EVERY_S \
        or any(e.get("state") == "candidate" and now - float(e.get("tried") or 0) >= SEND_RETRY_S
               for e in (st.get("outbox") or {}).values())


def participate(cfg: dict | None, post=None, fetch=None, now: float | None = None, judge=None, analyze=None,
                master: str | None = None, force: bool = False) -> dict:
    """Un ciclo: latido, informes pendientes, paneles (muestras de lo propio y votos de lo que toca juzgar)."""
    from arx.ai import peerreview
    from arx.modules import vaccines
    s = settings(cfg)
    now = time.time() if now is None else now
    out = {"beat": None, "sent": 0, "reviewed": 0, "samples": 0, "why": []}
    if not s["participate"]:
        return {**out, "why": ["not participating (arx network join)"]}
    has_ai = peerreview.ai_ready(cfg) or judge is not None
    if not has_ai:
        return {**out, "why": ["no AI provider on this host: it cannot report or judge"]}
    ident = identity()
    st = _load()
    if force or now - float(st.get("last_beat_try") or 0) >= BEAT_EVERY_S:
        out["beat"] = beat(cfg, post, now, ai=has_ai)
        try:   # 0.1.2 · canarios (R1): las firmas ciegas que la autoridad dejó para este nodo, en el relevo DEL ECO
            from arx.modules import canaryecho   # (W2/X3: el del índice firmado; ahí da de alta sus cebos)
            canaryecho.collect_tickets(ident, s["net"], canaryecho.relay_url(cfg), post, now)
        except Exception:  # noqa: BLE001
            pass
        fresh = _load()   # beat() apuntó su hora en el fichero: que el volcado final no la pise con la vieja
        for k in ("last_beat", "last_beat_try", "clock_skew_s", "attest_provider", "attest_probe_at",
                  "attest_memo"):
            if k in fresh:
                st[k] = fresh[k]
    # informes pendientes (la IA de este host decide si salen)
    for ip, entry in list((st.get("outbox") or {}).items()):
        if entry.get("state") != "candidate" or (not force and now - float(entry.get("tried") or 0) < SEND_RETRY_S):
            continue
        entry["tried"] = now
        obj, samples, why = prepare(cfg, entry, ident, now, judge, analyze)
        if not obj:
            entry.update(state="held", why=why)
            out["why"].append(f"{ip}: {why}")
            continue
        status, resp = _send(s, ident, "report", obj, post)
        local = jury.case_id(consensus.canonical(obj))   # el id lo calcula este host; el Worker no lo elige
        if 200 <= status < 300 and resp.get("case_id") != local:
            # otro id: se apunta el del relevo (para quien lo investigue; nunca para buscar paneles) y se le pregunta
            # por el de este host. Si no lo tiene, se reintenta más tarde y, tras unos cuantos, se deja «held» con el
            # porqué; la entrada no se pierde nunca (HZ#12 de la RV de D)
            rid = resp.get("case_id")
            entry["relay_case_id"] = rid if _is_hex64(rid) else None
            if not _relay_has(s, ident, local, post, now):
                entry["mismatches"] = int(entry.get("mismatches") or 0) + 1
                if entry["mismatches"] >= MAX_MISMATCHES:
                    entry.update(state="held", why="the relay answered another case id")
                continue
        if 200 <= status < 300:
            entry.update(state="sent", case_id=local, sent_at=now, samples=samples, samples_sent=[])
            entry.pop("mismatches", None)
            out["sent"] += 1
    # paneles
    if force or now - float(st.get("last_panels") or 0) >= PANELS_EVERY_S:
        st["last_panels"] = now
        try:
            raw = (fetch or _http_get)(s["panels_url"])
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            raw = None
        lab_master = vaccines.network_settings(cfg)["lab_master"]
        doc, why = open_panels(raw, s, (lab_master or vaccines.ASL_PUBKEY) if master is None else master,
                               datetime.fromtimestamp(now, timezone.utc)) if raw else (None, "unavailable")
        mine = {e.get("case_id"): e for e in (st.get("outbox") or {}).values() if e.get("state") == "sent"}
        panels = None
        if doc:
            panels, why = open_pages(doc, [ident["node"], *mine], s, fetch or _http_get)
            if panels is None:   # a medio publicar: nada de este índice se aplica; otra vuelta en unos minutos
                st["last_panels"] = now - PANELS_EVERY_S + PAGES_RETRY_S
        if panels is not None:
            st["panels_serial"], st["panels_delegation_serial"] = doc["serial"], doc["_delegation_serial"]
            _note_attest_key(st, doc, ident["node"])
            voted = st.setdefault("voted", {})
            for p in panels:
                if not _panel_ok(p) or now > p["deadline"] or doc["_left_out"](p["case_id"]):
                    continue
                if p["case_id"] in mine and mine[p["case_id"]].get("samples"):
                    out["samples"] += _upload_samples(s, ident, mine[p["case_id"]], p, post)
                if p["case_id"] in voted or not any(isinstance(j, dict) and j.get("node") == ident["node"]
                                                    for j in p["panel"]):
                    continue
                if _reviews_today(st, now) >= s["max_reviews_day"]:
                    out["why"].append("daily review quota reached")
                    break
                vote = review(cfg, p, ident, post, now, judge, analyze)
                day = time.strftime("%Y-%m-%d", time.gmtime(now))
                st["reviews_day"] = {day: _reviews_today(st, now) + 1}
                if vote:
                    voted[p["case_id"]] = {"at": now, "verdict": vote["verdict"], "target": p["target"].get("value")}
                    out["reviewed"] += 1
            cutoff = now - 30 * 86400
            st["voted"] = {k: v for k, v in voted.items() if float(v.get("at") or 0) >= cutoff}
        else:
            out["why"].append(f"panels: {why}")
    with _lock:
        cur = _load()
        cur.update({k: v for k, v in st.items() if k != "outbox"})
        box = cur.setdefault("outbox", {})
        for ip, entry in (st.get("outbox") or {}).items():   # lo que `consider` añadió mientras tanto, se queda
            box[ip] = entry
        _save(cur)
    return out


def participate_safely(cfg: dict | None) -> None:
    """Para el hilo de guardia: sin red o sin Worker, la defensa local sigue igual; nunca dos a la vez."""
    if _running.is_set():
        return
    _running.set()
    try:
        participate(config.load_config() or cfg)
    except Exception as e:  # noqa: BLE001
        from arx.modules import response
        response.record({"kind": "network_error", "sev": "info", "detail": type(e).__name__})
    finally:
        _running.clear()


# ── estado y CLI ─────────────────────────────────────────────────────────────
def stats(cfg: dict | None, fetch=None) -> dict | None:
    s = settings(cfg)
    try:
        raw = (fetch or _http_get)(f"{s['worker']}/stats")
        d = json.loads(raw)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None
    return d if isinstance(d, dict) else None


def status_text(cfg: dict | None, net_stats: dict | None = None) -> str:
    from arx.ai import peerreview
    s = settings(cfg)
    st = _load()
    lines = [tr("▸ Arx network (peer jury)")]
    lines.append(tr("  participating  {v}", v=tr("yes") if s["participate"] else tr("no (arx network join)")))
    lines.append(tr("  AI on this host {v}", v=tr("yes") if peerreview.ai_ready(cfg) else tr("no: it cannot report "
                                                                                             "or judge")))
    lines.append(tr("  samples shared {v}  ·  reviews per day {n}", v=s["share_samples"], n=s["max_reviews_day"]))
    if net_stats:
        online = int(net_stats.get("online_24h") or 0)
        n = jury.jury_size(online, s["net"])
        lines.append(tr("  network        {o} online (24 h) · jury in force {n} (needs {k})", o=online, n=n,
                        k=jury.need(n, s["net"])))
    lines.append(tr("  verified node  {v}", v=_attest_text(s, st)))
    lines.append(tr("  public log     {v}", v=relaylog.status_line()))
    if st.get("last_beat"):
        lines.append(tr("  last beat      {t}", t=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st["last_beat"]))))
    box = st.get("outbox") or {}
    if box:
        lines.append(tr("  reports        {n}", n=len(box)))
        for ip, e in sorted(box.items(), key=lambda kv: -float(kv[1].get("at") or 0))[:10]:
            lines.append(f"    {ip}  {e.get('state')}" + (f"  ({e.get('why')})" if e.get("why") else ""))
    voted = st.get("voted") or {}
    if voted:
        lines.append(tr("  reviews (30 d) {n}", n=len(voted)))
    return "\n".join(lines)


_PROVIDER_NAMES = {"gcp": "Google Cloud", "aws": "AWS", "azure": "Azure", "oracle": "Oracle Cloud",
                   "alibaba": "Alibaba Cloud"}


def _attest_text(s: dict, st: dict) -> str:
    """Qué prueba de instancia manda este nodo (rc12). Lo que decide la autoridad se ve en su foto de elegibles."""
    if s["attest"] == "off":
        return tr("off (network.attest = off)")
    if not _is_hex64(st.get("attest_key")):
        return tr("waiting for the authority key (it comes with the signed panels)")
    p = st.get("attest_provider")
    if p in _PROVIDER_NAMES:
        return tr("{p} signs this instance; the proof goes sealed for the authority with each beat",
                  p=_PROVIDER_NAMES[p])
    if p == "tpm":
        return tr("the factory key of its TPM identifies this server; the proof goes sealed for the authority with each "
                  "beat")
    if p == "none":
        return tr("no: its provider does not sign its identity and it has no TPM with a factory certificate; it takes "
                  "part the same, with the same weight")
    return tr("not checked yet (next beat)")


def preview_text(cfg: dict | None, blocks: list[dict]) -> str:
    """El informe que saldría de este host para esos bloqueos, sin enviar nada, sin preguntar a la IA y sin ejecutar
    el sandbox. Por eso no es «exactamente» lo que saldría: las muestras se enseñan como candidatas y, al enviar, solo
    viajan las que su sandbox da por maliciosas (HZ#18 de la RV de D)."""
    ident = identity()
    share = settings(cfg)["share_samples"]
    out = []
    for b in blocks:
        obj, _samples, why = prepare(cfg, {"block": b}, ident, judge=lambda facts: {"verdict": "confirm"},
                                     analyze=lambda data: {"verdict": "unknown"})
        out.append(json.dumps(obj, indent=1, ensure_ascii=False) if obj else tr("Not reportable: {why}", why=why))
        cands = [f"{hashlib.sha256(data).hexdigest()} ({typ}, {len(data)} B)"
                 for _q, data, typ in _sample_candidates(b, share)][:jury.MAX_SAMPLES] if obj else []
        if cands:
            out.append(tr("Samples from this intrusion's quarantine that its sandbox would analyse before sending "
                          "(only those it finds malicious travel): {list}", list=", ".join(cands)))
    if not out:
        return tr("Nothing to share: only public addresses of an intrusion or a repeat offender can be reported.")
    return "\n".join([tr("This is the report that would be sent to the Arx network if the AI on this host agrees "
                         "(nothing else from your server). Which samples go with it is decided by the sandbox when it "
                         "is sent: only those it finds malicious travel, encrypted, only to the jurors drawn:")]
                     + out)


def cli(args: list[str]) -> int:
    """arx network [status|join|leave|sync|reviews|preview <ref>]"""
    cmd = args[0] if args else "status"
    cfg = config.load_config() or {}   # para decidir (status, sync: lo en vigor); para editar, el fichero
    if cmd == "status":
        print(status_text(cfg, stats(cfg)))
        return 0
    if cmd in ("join", "leave"):
        if os.geteuid() != 0:
            print(tr("Needs root (sudo)."))
            return 1
        disk = config.load_config_disk() or {}
        disk.setdefault("network", {})["participate"] = cmd == "join"
        from arx.modules import config_cli
        ok, why = config_cli.official_save(disk, f"network {cmd}")
        if not ok:
            print("⛔ " + why)
            return 1
        cfg = config.load_config() or {}
        if cmd == "join":
            from arx.ai import peerreview
            print(tr("Joined the Arx network as reporter and juror.") if peerreview.ai_ready(cfg) else
                  tr("Joined, but this host has no AI provider: it cannot report or judge until you configure one "
                     "(arx setup)."))
        else:
            print(tr("Left the Arx network. This host keeps receiving what the network approves (network.feed)."))
        return 0
    if cmd == "sync":
        if os.geteuid() != 0:
            print(tr("Needs root (sudo)."))
            return 1
        from arx.modules import gatesign
        if gatesign.held():
            # 0.1.2 (gatesign): la llave de red la tiene el gate; firma por esta orden con el permiso de una cuenta
            from arx import accounts
            creds = accounts.authorize_creds("configure", "network sync")
            if creds is None:
                print(tr("The guardian syncs with the Arx network on its own cycle; a sync now needs an account with "
                         "«configure»."))
                return 1
            gatesign.set_auth(creds.gate)
        from arx.modules import destkeys
        destkeys.account_for("configure", "network sync", destkeys.ai_entries(cfg), optional=True)
        if _running.is_set():
            return 0
        _running.set()
        try:
            res = participate(cfg, force=True)
        finally:
            _running.clear()
        print(tr("beat {b} · reports sent {s} · samples {m} · reviews {r}",
                 b=(res.get("beat") or {}).get("status", "—"), s=res["sent"], m=res["samples"], r=res["reviewed"]))
        for why in res["why"]:
            print("  · " + why)
        from arx.modules import vaccines
        out = vaccines.update_network()
        print(tr("network channel: {r}", r=out.get("reason") or tr("{n} applied, {w} withdrawn",
                                                                    n=len(out.get("applied") or []),
                                                                    w=len(out.get("withdrawn") or []))))
        return 0
    if cmd == "reviews":
        for case, v in sorted((_load().get("voted") or {}).items(), key=lambda kv: -float(kv[1].get("at") or 0)):
            print(f"  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(v.get('at') or 0))}  {v.get('target')}  "
                  f"{v.get('verdict')}  {case[:12]}")
        return 0
    if cmd == "preview":
        from arx.modules import response
        ref = args[1] if len(args) > 1 else ""
        hits = [b for b in response._load_blocks() if ref and ref in (str(b.get("fp")), str(b.get("group")),
                                                                       str((b.get("revert") or {}).get("ip")))]
        if not hits:
            print(tr("No block matches {q}.", q=ref))
            return 1
        print(preview_text(cfg, hits))
        return 0
    print(tr("usage: arx network [status|join|leave|sync|reviews|preview <ref>]"))
    return 2
