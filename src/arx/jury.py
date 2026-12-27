"""Arx · jury — el jurado de pares de la red de Arx (rc11). Puro: sin red, sin host, sin reloj propio.

Lo usan igual el NAS (la autoridad: sortea, cuenta y firma el canal «red»), cada Arx que hace de jurado y cada Arx
que recibe el canal (vuelve a contar los votos firmados antes de aplicar nada). Especificación completa:
DevelopDocs/diseno-red-pares-rc11.md. Lo esencial:

  · Un informe es un objeto firmado por quien lo manda; su `case_id` es el sha256 de sus bytes con un contexto.
  · El jurado lo sortea la aleatoriedad pública de drand (quicknet) de una ronda que se deriva del `at` firmado del
    informe, nunca de cuándo lo procesa alguien: nadie elige ronda, ni piscina, ni jurado.
  · Ningún jurado comparte país, ASN ni prefijo con quien informa; entre ellos, topes por ASN, prefijo y país (no
    exclusividad: los Arx honestos se agrupan en pocos proveedores).
  · Quien no vota no confirma; aprobado = confirmaciones ≥ max(5, ⌈0,6·n⌉) y ningún veto.
  · Todo objeto firmado lleva `ctx` (qué es) y `net` (prod | lab): nada de un contexto vale en otro.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re

NETS = ("prod", "lab")
DRAND_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"   # quicknet
DRAND_GENESIS = 1692803367
DRAND_PERIOD = 3
CASE_WINDOW_S = 600          # un caso por objetivo y ventana de 10 min (gana el case_id más bajo)
DRAW_DELAY_WINDOWS = 3       # la ronda es la del final de la tercera ventana tras el `at` del informe
SEEN_BEFORE_S = 60           # el NAS tiene que haber visto el caso antes de T − 60 s
CLOCK_SKEW_S = 300
CASE_TTL_S = 48 * 3600
ITEM_MAX_TTL_S = 7 * 86400
MAX_DRAWS_PER_TARGET_30D = 2
MAX_REPORTS_PER_NODE_DAY = 20
REPORT_MIN_CONFIDENCE = 80   # quien informa solo manda lo que su código da por ≥ 80 (y su modelo no frenó)
BOOTSTRAP_MIN_POOL = 200
BOOTSTRAP_MIN_ASNS = 15

KINDS = ("c2", "origin", "repeat", "beacon")
VERDICTS = ("confirm", "insufficient", "veto", "recuse")
LLM_VERDICTS = ("confirm", "insufficient", "none")
# Lo que un jurado puede aportar de SU host. Solo lo que no se falsifica con la IP de otro (TCP establecido, su propio
# sandbox) confirma; los escaneos, SYN sueltos, UDP o ICMP nunca cuentan.
SIGNALS = ("auth_attempts", "intrusion_actor", "blocked_here", "sample_malicious", "sample_known_here",
           "legit_established_login", "beacon_corroborated", "beacon_here", "legit_service_dest")
CONFIRMING = frozenset({"auth_attempts", "intrusion_actor", "blocked_here", "sample_malicious"})
# 0.1.2 · cobertura-red (revisión 0.1.2, 06-idea C): el jurado de latidos. Un latido periódico es débil en un host (un
# agente legítimo también late); el mismo IP:puerto con el mismo ritmo en BEACON_MIN_REPORTERS hosts de redes, países y
# proveedores distintos, que no se conocen, no lo es. Un caso «beacon» solo lo abre la autoridad cuando tiene esos
# informes (cada uno firmado por su host, sin nada del host: IP, puerto, periodo, latidos y pruebas). Cada jurado
# vuelve a abrir esas firmas (`beacon_quorum`): eso es su `beacon_corroborated`, lo único que confirma un caso así; si
# este host late también, `beacon_here`; si un servicio suyo tiene ese destino aprendido, `legit_service_dest` veta.
BEACON_CONFIRMING = frozenset({"beacon_corroborated"})
BEACON_VETO = frozenset({"legit_service_dest", "legit_established_login"})
# revisión 0.1.2 (S2): re-verificar las firmas de los informantes no es evidencia propia (ya lo hizo la autoridad). Un
# caso «beacon» solo se aprueba si, además, BEACON_MIN_OWN jurados traen algo de su host: el mismo latido o lo que
# confirma un caso normal (intentos de acceso, un bloqueo, una intrusión desde esa IP).
BEACON_OWN = frozenset({"beacon_here"}) | CONFIRMING
BEACON_MIN_OWN = 2
# quórum de informantes (decisión para Mauricio, aceptada): 3 de sistemas autónomos distintos (ronda 3: ya no basta con
# 5 prefijos de cualquier ASN: un solo proveedor los da)
BEACON_MIN_REPORTERS = 3
BEACON_EVIDENCE_FIELDS = {"period", "beats", "coherence", "madm"}
# 0.1.2 · lim-confianza (L3-3): la evidencia lleva además su serie (minutes, t0) y, si estaba comprometida de antemano en
# un latido del jurado, su apertura (obs). Las estadísticas se recalculan de la serie (beaconstats): no se creen.
BEACON_EVIDENCE_EXTRA = {"minutes", "t0", "obs"}
OBS_FIELDS = {"at", "salt", "i", "n", "proof"}
BEACON_PERIOD_TOL = 0.25       # periodos compatibles: a ±25 % del de quien abre el caso
BEACON_WINDOW_S = 72 * 3600    # los informes de un mismo latido, en tres días
BEACON_ITEM_TTL_S = 72 * 3600  # lo aprobado se corta tres días (un C2 que cambia de IP no merece una semana)
BEACON_FIELDS = {"port", "period", "beats", "tests"}
TACTICS = frozenset({"TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006", "TA0007", "TA0010", "TA0011",
                     "TA0040", "TA0112"})
TECHNIQUES = frozenset({"T1003", "T1021", "T1046", "T1053", "T1059", "T1071", "T1078", "T1098", "T1105", "T1110",
                        "T1486", "T1496", "T1543", "T1548"})
TIMELINE_CODES = frozenset({"access", "exec", "persist", "privesc", "evasion", "impact", "discovery", "bruteforce",
                            "c2_contact"})
SAMPLE_TYPES = ("elf", "script", "other")
SAMPLE_VERDICTS = ("malicious", "suspicious", "clean", "unknown")
MAX_SAMPLES = 3
MAX_TIMELINE = 30
_HEX64 = re.compile(r"[0-9a-f]{64}")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace")


def _hex64(v) -> bool:
    return isinstance(v, str) and bool(_HEX64.fullmatch(v))


def _int(v, lo: int, hi: int) -> bool:
    return type(v) is int and lo <= v <= hi


# ── tamaños y tiempos ────────────────────────────────────────────────────────
# solo con net = "lab": un jurado, que confirma. Las VMs de laboratorio son pocas y una hace de atacante; el recuento con
# varios jurados lo cubren las pruebas (y en prod nunca baja de 7 y 5)
LAB_JURY = 1


def jury_size(pool_size: int, net: str = "prod") -> int:
    """n según la piscina de elegibles: 7, 15 desde 1000 (la cifra de Mauricio) y 25 desde 10 000."""
    if net == "lab":
        return LAB_JURY
    return 25 if pool_size >= 10_000 else 15 if pool_size >= 1000 else 7


def need(n: int, net: str = "prod") -> int:
    """Confirmaciones exigidas: el 60 % del jurado, y nunca menos de 5 (en el laboratorio, todos)."""
    if net == "lab":
        return n
    return max(5, math.ceil(0.6 * n))


def draw_time(at: int) -> int:
    """T: el final de la tercera ventana de 10 min tras el `at` del informe."""
    return (int(at) // CASE_WINDOW_S + DRAW_DELAY_WINDOWS) * CASE_WINDOW_S


def drand_round(at: int) -> int:
    """La ronda de quicknet que sortea un informe firmado en `at` (la primera emitida en T o después)."""
    t = draw_time(at)
    return 1 + max(0, math.ceil((t - DRAND_GENESIS) / DRAND_PERIOD))


def pool_hour(at: int) -> int:
    """La foto de la piscina que cuenta: la de la hora anterior a la del informe (ya firmada cuando llega)."""
    return int(at) // 3600 - 1


def case_window(at: int) -> int:
    return int(at) // CASE_WINDOW_S


def case_id(payload: bytes) -> str:
    return hashlib.sha256(b"arx-case-v1" + payload).hexdigest()


def randomness_of(signature_hex: str) -> str:
    """drand: la aleatoriedad de una ronda es el sha256 de su firma."""
    return hashlib.sha256(bytes.fromhex(signature_hex)).hexdigest()


# ── el reparto por páginas ───────────────────────────────────────────────────
BUCKETS = tuple(2 ** k for k in range(9))      # 1, 2, 4 … 256: los cubos posibles de lo que la autoridad publica


def bucket(key: str, buckets: int) -> int:
    """El cubo de una llave o de un case_id (64 hex): `int(key[:8], 16) % buckets`, con `buckets` potencia de 2 de 1 a 256.

    La autoridad pone cada caso en el cubo de cada jurado y en el de su case_id; cada Arx baja solo el de su llave y los
    de sus propios informes. Quien lo implemente fuera de Python usa `tests/vectors/jury.json`."""
    if type(buckets) is not int or buckets not in BUCKETS:
        raise ValueError("buckets must be a power of two from 1 to 256")
    if not _hex64(key):
        raise ValueError("key must be 64 lowercase hex digits")
    return int(key[:8], 16) % buckets


# ── la piscina y el sorteo ───────────────────────────────────────────────────
POOL_FIELDS = ("node", "x25519", "asn", "country", "prefix_h")
# nodo verificado por la firma de su proveedor o del fabricante de su TPM (attest.py); no da peso en el sorteo. Los de
# 0.1.3 entran en la piscina publicada cuando ya la leen todos (authority.py, `_shown`): una versión anterior no los
# conoce y le saldría otra raíz
VERIFIED = ("aws", "gcp", "azure", "oracle", "alibaba", "tpm")


def pool_entry(node: dict) -> dict:
    """La entrada de un nodo en la foto. «v» (el proveedor que firmó su identidad) solo si está verificado: una foto sin
    nodos verificados conserva su raíz de siempre."""
    out = {k: node.get(k) for k in POOL_FIELDS}
    if node.get("v") in VERIFIED:
        out["v"] = node["v"]
    return out


def pool_root(pool: list[dict]) -> str:
    """El sha256 de la foto, en orden de llave: la misma piscina da siempre la misma raíz."""
    return hashlib.sha256(canonical(sorted((pool_entry(p) for p in pool), key=lambda p: str(p["node"])))).hexdigest()


def seed(round_: int, randomness: str, cid: str, root: str) -> bytes:
    return hashlib.sha256(b"arx-jury-v1" + DRAND_CHAIN.encode() + str(int(round_)).encode() + bytes.fromhex(randomness)
                          + bytes.fromhex(cid) + bytes.fromhex(root)).digest()


def order(pool: list[dict], s: bytes) -> list[dict]:
    """La piscina en el orden del sorteo: sha256(semilla ‖ llave) de menor a mayor."""
    return sorted(pool, key=lambda p: hashlib.sha256(s + bytes.fromhex(str(p["node"]))).digest())


def caps(n: int) -> dict:
    return {"asn": math.ceil(n / 4), "prefix": 1, "country": math.ceil(n / 3)}


def draw(cid: str, round_: int, randomness: str, pool: list[dict], reporter: dict, n: int | None = None,
         recused: set | frozenset = frozenset(), net: str = "prod", keep: list | None = None,
         others: list | tuple = ()) -> list[dict] | None:
    """El jurado de un caso (n entradas de la piscina, en orden de sorteo) o None si la piscina no da para tanto.

    `reporter`: {node, asn, country, prefix_h} de quien informa. `recused`: llaves que se recusaron firmando. `keep`:
    las llaves del jurado anterior (una recusación conserva a los demás en su sitio y solo rellena la plaza libre con
    el siguiente válido del orden; recalcular desde cero dejaría que un jurado se recusara para expulsar a otro, ya
    que al liberar sus topes entraría alguien antes en el orden)."""
    n = n or jury_size(len(pool), net)
    if net != "lab" and any(reporter.get(k) in (None, "") for k in ("asn", "country", "prefix_h")):
        return None   # sin saber de dónde informa, no se puede excluir su país, proveedor ni rango: sin jurado
    root = pool_root(pool)
    lim = caps(n) if net != "lab" else {"asn": n, "prefix": n, "country": n}   # lab: mismas VMs, mismo proveedor
    # el jurado a conservar es el de ANTES de esta recusación (keep explícito, o el que saldría sin recusar nada): así
    # una recusación nunca reordena a los demás ni abre la puerta a quien los topes dejaban fuera
    if keep is None and recused:
        base = draw(cid, round_, randomness, pool, reporter, n, net=net, others=others)
        keep = [p["node"] for p in base] if base else []
    used = {"asn": {}, "prefix": {}, "country": {}}
    panel = []
    keep = [k for k in (keep or []) if k not in recused]
    by_node = {p["node"]: p for p in pool}
    ordered = order(pool, seed(round_, randomness, cid, root))
    # primero los que ya estaban (menos el recusado), en su orden del sorteo; luego el resto del orden rellena
    for p in [by_node[k] for k in sorted(keep, key=lambda k: ordered.index(by_node[k]) if k in by_node else len(pool))
              if k in by_node] + [p for p in ordered if p["node"] not in keep]:
        if p["node"] == reporter.get("node") or p["node"] in recused:
            continue
        if net != "lab" and any(p.get(k) is None or p.get(k) == reporter.get(k) for k in ("asn", "country", "prefix_h")):
            continue
        # 0.1.2 (S2): en un caso con corroboración, tampoco quien corrobora ni su red: votaría su propio informe
        if any(p["node"] == o.get("node") or (net != "lab" and any(p.get(k) == o.get(k) for k in
                                                                   ("asn", "country", "prefix_h")))
               for o in others or () if isinstance(o, dict)):
            continue
        keys = {"asn": p["asn"], "prefix": p["prefix_h"], "country": p["country"]}
        if any(used[k].get(v, 0) >= lim[k] for k, v in keys.items()):
            continue
        for k, v in keys.items():
            used[k][v] = used[k].get(v, 0) + 1
        panel.append(p)
        if len(panel) == n:
            return panel
    return None


# ── el informe ───────────────────────────────────────────────────────────────
_EMBEDS_V4 = (ipaddress.ip_network("::/96"), ipaddress.ip_network("::ffff:0:0/96"),
              ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"),
              ipaddress.ip_network("2002::/16"), ipaddress.ip_network("2001::/32"))


def target_ip(value) -> str | None:
    """La IP del objetivo, reimpresa por ipaddress, si es una sola dirección global; si no, None.

    Una IPv6 que lleva dentro una IPv4 (mapeada, compatible, NAT64, 6to4, Teredo) no vale: la misma IPv4 escrita de
    cuatro formas serían cuatro objetivos (esquivaría el tope por objetivo y las listas de «nunca bloquear»), y un
    bloqueo /128 no cortaría su tráfico IPv4."""
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    if ip.version == 6 and any(ip in n for n in _EMBEDS_V4):
        return None
    return str(ip) if ip.is_global and not ip.is_multicast else None


def report_problem(obj, net: str) -> str | None:
    """Por qué un informe (ya abierto con su firma) no vale; None si vale. Solo forma: lo demás lo mira el NAS."""
    if not isinstance(obj, dict) or obj.get("ctx") != "arx-report-v1" or obj.get("net") != net:
        return "context"
    if not _hex64(obj.get("node")) or not _int(obj.get("at"), 1_600_000_000, 4_000_000_000):
        return "identity"
    t = obj.get("target")
    if not isinstance(t, dict) or t.get("type") != "ip" or target_ip(t.get("value")) != t.get("value"):
        return "target"
    if obj.get("kind") not in KINDS:
        return "kind"
    tac = obj.get("tactics")
    if not isinstance(tac, list) or len(tac) > 12 or any(x not in TACTICS and x not in TECHNIQUES for x in tac):
        return "tactics"
    tl = obj.get("timeline")
    if not isinstance(tl, list) or len(tl) > MAX_TIMELINE or any(
            not isinstance(e, dict) or set(e) != {"code", "n", "dt"} or e["code"] not in TIMELINE_CODES
            or not _int(e["n"], 1, 1_000_000) or not _int(e["dt"], 0, 30 * 86400) for e in tl):
        return "timeline"
    sm = obj.get("samples")
    if not isinstance(sm, list) or len(sm) > MAX_SAMPLES or len({s.get("sha256") for s in sm
                                                                  if isinstance(s, dict)}) != len(sm) or any(
            not isinstance(s, dict) or set(s) != {"sha256", "type", "size", "verdict"} or not _hex64(s["sha256"])
            or s["type"] not in SAMPLE_TYPES or not _int(s["size"], 1, 1024 * 1024)
            or s["verdict"] not in SAMPLE_VERDICTS for s in sm):
        return "samples"
    ai = obj.get("ai")
    if not isinstance(ai, dict) or set(ai) != {"verdict", "confidence"} or ai["verdict"] != "confirm" \
            or not _int(ai["confidence"], REPORT_MIN_CONFIDENCE, 100):
        return "ai"
    base = {"ctx", "net", "node", "at", "target", "kind", "tactics", "timeline", "samples", "ai"}
    if obj["kind"] == "beacon":
        b = obj.get("beacon")
        if not isinstance(b, dict) or set(b) != BEACON_FIELDS or not _int(b["port"], 1, 65535) \
                or not _int(b["period"], 60, 86400) or not _int(b["beats"], 12, 1_000_000) \
                or not _int(b["tests"], 2, 3) or obj["samples"]:
            return "beacon"
        from arx.modules import cdn
        if cdn.is_cdn(str((obj.get("target") or {}).get("value") or "")):
            return "cdn"   # ronda 3 (S2): nunca hacia una CDN, lo compruebe quien lo compruebe
        base = base | {"beacon"}
    if set(obj) != base:
        return "fields"
    return None


def beacon_evidence_ok(ev, period: int | None = None) -> bool:
    """Ronda 3 (S2): el `beacon_here` de un jurado lleva las estadísticas de SU serie, y tienen que tener sentido: un
    periodo de 1 min a 1 día, al menos 12 latidos, y o bien coherencia ≥ 0,9 o bien dispersión (MAD/mediana) ≤ 0,3; si
    se conoce el periodo del caso, compatible con él. Un jurado que solo dice «yo también» no aporta nada.
    0.1.2 · lim-confianza (L3-3): y salen de la serie que trae (minutes): se recalculan aquí, igual en la autoridad y en
    cada receptor. Cuatro números inventados ya no bastan."""
    if not isinstance(ev, dict) or not BEACON_EVIDENCE_FIELDS <= set(ev) <= BEACON_EVIDENCE_FIELDS | BEACON_EVIDENCE_EXTRA:
        return False
    from arx import beaconstats
    if not beaconstats.stats_match(ev) or ev.get("beats") != len(ev.get("minutes") or []) \
            or not _int(ev.get("t0"), 0, 2**40):
        return False
    obs = ev.get("obs")
    if obs is not None and (not isinstance(obs, dict) or set(obs) != OBS_FIELDS or not _hex64(obs.get("salt"))
                            or not _int(obs.get("at"), 1_600_000_000, 4_000_000_000)
                            or not _int(obs.get("n"), 1, 4096) or not _int(obs.get("i"), 0, 4095)
                            or not isinstance(obs.get("proof"), list) or len(obs["proof"]) > 16
                            or not all(_hex64(x) for x in obs["proof"])):
        return False
    if not _int(ev.get("period"), 60, 86400) or not _int(ev.get("beats"), 12, 1_000_000):
        return False
    coh, madm = ev.get("coherence"), ev.get("madm")
    if coh is not None and not (isinstance(coh, (int, float)) and 0 <= coh <= 1):
        return False
    if madm is not None and not (isinstance(madm, (int, float)) and 0 <= madm <= 5):
        return False
    if not ((coh is not None and coh >= 0.9) or (madm is not None and madm <= 0.3)):
        return False
    return period is None or abs(int(ev["period"]) - int(period)) <= BEACON_PERIOD_TOL * int(period)


def beacon_compatible(lead: dict, other: dict) -> bool:
    """¿Son dos informes «beacon» válidos el mismo latido? Mismo objetivo y puerto, periodo a ±BEACON_PERIOD_TOL, en
    BEACON_WINDOW_S y de nodos distintos."""
    a, b = lead.get("beacon") or {}, other.get("beacon") or {}
    return (other.get("kind") == "beacon" and lead.get("kind") == "beacon" and other.get("node") != lead.get("node")
            and other.get("target") == lead.get("target") and b.get("port") == a.get("port")
            and abs(int(b.get("period") or 0) - int(a.get("period") or 0)) <= BEACON_PERIOD_TOL * int(a.get("period") or 0)
            and abs(int(other.get("at") or 0) - int(lead.get("at") or 0)) <= BEACON_WINDOW_S)


def beacon_quorum(lead: dict, sealed: list, net: str, unseal) -> int:
    """Cuántos hosts distintos (contando a quien abre el caso) informan del mismo latido: cada sobre de `sealed` se
    abre con la llave de su nodo y tiene que ser un informe válido y compatible (`beacon_compatible`). Lo que la
    autoridad mira además (redes, países y proveedores distintos, antigüedad) lo firma ella en el panel."""
    if report_problem(lead, net) or lead.get("kind") != "beacon":
        return 0
    nodes = {lead["node"]}
    for env in sealed or []:
        node = env.get("node") if isinstance(env, dict) else None
        body = unseal(env, node) if isinstance(node, str) and _hex64(node) else None
        if not isinstance(body, dict) or body.get("node") != node or report_problem(body, net) \
                or not beacon_compatible(lead, body):
            continue
        nodes.add(node)
    return len(nodes)


# ── el voto ──────────────────────────────────────────────────────────────────
def vote_body(net: str, cid: str, round_: int, root: str, target: dict, juror: str, verdict: str, signals: list,
              sandbox: list, llm: str, at: int, evidence: dict | None = None) -> dict:
    out = {"ctx": "arx-vote-v1", "net": net, "case_id": cid, "round": int(round_), "pool_root": root,
           "target": target, "juror": juror, "verdict": verdict, "signals": sorted(set(signals)),
           "sandbox": sandbox, "llm": llm, "at": int(at)}
    if evidence is not None:
        out["evidence"] = evidence
    return out


def vote_problem(body, net: str, cid: str, round_: int, root: str, target: dict, juror: str,
                 kind: str | None = None) -> str | None:
    """Por qué un voto (abierto con la llave de `juror`) no vale para ESTE caso; None si vale. `kind`: el del caso (un
    caso «beacon» se confirma y se veta con sus propias señales)."""
    if not isinstance(body, dict) or body.get("ctx") != "arx-vote-v1" or body.get("net") != net:
        return "context"
    if body.get("case_id") != cid or body.get("round") != round_ or body.get("pool_root") != root \
            or body.get("target") != target or body.get("juror") != juror:
        return "binding"
    if body.get("verdict") not in VERDICTS or body.get("llm") not in LLM_VERDICTS:
        return "verdict"
    sig = body.get("signals")
    if not isinstance(sig, list) or any(s not in SIGNALS for s in sig) or len(set(sig)) != len(sig):
        return "signals"
    sb = body.get("sandbox")
    if not isinstance(sb, list) or len(sb) > MAX_SAMPLES or any(
            not isinstance(x, dict) or set(x) != {"sha256", "verdict"} or not _hex64(x["sha256"])
            or x["verdict"] not in SAMPLE_VERDICTS for x in sb):
        return "sandbox"
    confirming, veto = (BEACON_CONFIRMING, BEACON_VETO) if kind == "beacon" else \
        (CONFIRMING, frozenset({"legit_established_login"}))
    if body["verdict"] == "confirm" and not (set(sig) & confirming):
        return "confirm without own evidence"   # un modelo nunca aprueba solo
    if body["verdict"] == "confirm" and body["llm"] != "confirm":
        return "confirm without the model's agreement"   # y sin su modelo tampoco: el modelo solo puede frenar
    if body["verdict"] == "veto" and not (set(sig) & veto):
        return "veto without evidence"
    if "evidence" in body and (kind != "beacon" or not beacon_evidence_ok(body["evidence"])):
        return "evidence"
    if kind == "beacon" and "beacon_here" in sig and not beacon_evidence_ok(body.get("evidence")):
        return "beacon_here without its intervals"
    if not _int(body.get("at"), 1_600_000_000, 4_000_000_000):
        return "time"
    return None


def obs_opens(ev: dict, ip: str, port: int, root: str) -> bool:
    """L3-3: ¿la serie de la evidencia es una hoja del compromiso `root` (el que el jurado publicó en su latido)?"""
    from arx import beaconstats
    obs = ev.get("obs") if isinstance(ev, dict) else None
    if not isinstance(obs, dict) or not isinstance(ev.get("minutes"), list):
        return False
    leaf = beaconstats.obs_leaf(str(obs.get("salt")), ip, int(port), int(ev.get("t0") or 0), ev["minutes"])
    return beaconstats.merkle_verify(leaf, int(obs.get("i", -1)), int(obs.get("n", 0)), obs.get("proof"), root)


def tally(panel: list[str], votes: dict[str, dict], n: int, net: str = "prod", kind: str | None = None,
          period: int | None = None, obs_ok: set | None = None) -> dict:
    """El recuento de un caso. `panel`: las llaves del jurado (sin recusados); `votes`: llave → cuerpo de voto ya
    abierto y comprobado (vote_problem). Quien no votó no confirma. Un caso «beacon» además necesita BEACON_MIN_OWN
    confirmaciones con evidencia del propio host del jurado (S2); un `beacon_here` cuenta solo con sus estadísticas, y
    con `period` (la autoridad, que tiene el informe) compatibles con el del caso."""
    confirms = sum(1 for k in panel if (votes.get(k) or {}).get("verdict") == "confirm")
    vetoes = [k for k in panel if (votes.get(k) or {}).get("verdict") == "veto"]
    approved = confirms >= need(n, net) and not vetoes
    out = {"confirms": confirms, "vetoes": vetoes, "voted": sum(1 for k in panel if k in votes), "need": need(n, net)}
    if kind == "beacon":
        # L3-3: con `obs_ok` (los jurados cuya serie la autoridad encontró comprometida ANTES del caso, firmado por ella
        # en el ítem), un beacon_here solo cuenta si su jurado está ahí
        def has_own(k: str, v: dict) -> bool:
            sig = set(v.get("signals") or ())
            here = "beacon_here" in sig and beacon_evidence_ok(v.get("evidence"), period) \
                and (obs_ok is None or k in obs_ok)
            return bool(sig & CONFIRMING) or here
        own = sum(1 for k in panel if (votes.get(k) or {}).get("verdict") == "confirm"
                  and has_own(k, votes.get(k) or {}))
        out["own"] = own
        approved = approved and own >= (1 if net == "lab" else BEACON_MIN_OWN)
    out["approved"] = approved
    return out


# ── lo que comprueba cada Arx antes de aplicar un ítem del canal «red» ───────
ITEM_FIELDS = {"ctx", "net", "case_id", "target", "kind", "expires", "reporter", "draw", "panel", "votes"}


def verified_confirms(item: dict, bodies: dict) -> int:
    """Cuántas confirmaciones de un ítem vienen de jurados que la autoridad dio por verificados (rc12; solo se
    muestra, no cuenta para nada): `bodies`, los votos que abrió `verify_item`."""
    d = item.get("draw") if isinstance(item, dict) else None
    marked = set(d.get("verified") or []) if isinstance(d, dict) and isinstance(d.get("verified"), list) else set()
    return sum(1 for juror, body in (bodies or {}).items()
               if juror in marked and isinstance(body, dict) and body.get("verdict") == "confirm")


def verify_item(item, net: str, issued: int, unseal, bodies: dict | None = None) -> tuple[str | None, str]:
    """(IP, "") si el ítem trae un jurado que de verdad aprobó; (None, por qué) si no.

    `unseal(sealed, public_hex)` abre un sobre firmado (consensus.unseal). Esto no repite el sorteo (para eso, la
    auditoría con la foto publicada): comprueba que cada voto lo firmó una llave del panel, que todos atan el mismo
    caso, ronda, piscina y objetivo, que son únicos y que llegan a lo exigido para ese tamaño de piscina."""
    if not isinstance(item, dict) or set(item) != ITEM_FIELDS or item.get("ctx") != "arx-network-item-v1" \
            or item.get("net") != net:
        return None, "malformed item"
    t, d = item.get("target"), item.get("draw")
    ip = target_ip((t or {}).get("value")) if isinstance(t, dict) and t.get("type") == "ip" else None
    if not ip or ip != t.get("value"):
        return None, "target"
    if item.get("kind") not in KINDS or not _hex64(item.get("case_id")):
        return None, "malformed item"
    if item.get("kind") == "beacon":
        from arx.modules import cdn
        if cdn.is_cdn(ip):
            return None, "cdn"   # ronda 3 (S2): el receptor de vacunas tampoco corta una IP de CDN por un latido
    ttl = BEACON_ITEM_TTL_S if item.get("kind") == "beacon" else ITEM_MAX_TTL_S
    if not _int(item.get("expires"), 0, int(issued) + ttl):
        return None, "expiry beyond the channel limit"
    if not isinstance(d, dict) or d.get("chain") != DRAND_CHAIN or not _int(d.get("round"), 1, 10**12) \
            or not _hex64(d.get("randomness")) or not _hex64(d.get("pool_root")) \
            or not _int(d.get("pool_size"), 1, 10**8):
        return None, "draw"
    n = jury_size(d["pool_size"], net)
    if d.get("n") != n or d.get("need") != need(n, net):
        return None, "jury size does not match the pool"
    panel = item.get("panel")
    if not isinstance(panel, list) or len(panel) != n or len(set(panel)) != n or not all(_hex64(k) for k in panel):
        return None, "panel"
    rep = item.get("reporter")
    if not isinstance(rep, dict) or not _hex64(rep.get("node")) or not _hex64(rep.get("report_hash")) \
            or rep["node"] in panel:
        return None, "reporter"
    votes = {}
    for sealed in item.get("votes") if isinstance(item.get("votes"), list) else []:
        juror = sealed.get("node") if isinstance(sealed, dict) else None
        if juror not in panel or juror in votes:
            return None, "vote from outside the panel or repeated"
        body = unseal(sealed, juror)
        why = vote_problem(body, net, item["case_id"], d["round"], d["pool_root"], t, juror,
                           item.get("kind")) if body else "signature"
        if why:
            return None, f"vote: {why}"
        votes[juror] = body
    obs_ok = d.get("obs_ok")   # L3-3: lo que comprobó la autoridad (va firmado con el ítem)
    if obs_ok is not None and (not isinstance(obs_ok, list) or not all(_hex64(k) for k in obs_ok)):
        return None, "draw"
    res = tally(panel, votes, n, net, item.get("kind"), obs_ok=set(obs_ok) if obs_ok is not None else None)
    if res["vetoes"]:
        return None, "vetoed"
    if not res["approved"]:
        return None, "not enough confirmations" if res["confirms"] < res["need"] else "no juror saw it from its own host"
    if bodies is not None:
        bodies.update(votes)
    return ip, ""
