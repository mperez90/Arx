#!/usr/bin/env python3
"""Arx · la autoridad de la red de Arx (rc11): registro de nodos, foto de la piscina, sorteo, recuento y firma.

Corre en el NAS de ASL (contenedor `arx-red`: sin puertos, solo salida, uid 1001, raíz de solo lectura) y, el día que
toque, en un VPS (systemd): el mismo fichero. Manda la especificación (DevelopDocs/diseno-red-pares-rc11.md). Lo puro
(sorteo, recuento, forma de informes, votos e ítems) es `arx.jury`; aquí, lo que necesita memoria, reloj y red:

  · tirar del relevo (`/network/v1/export`, sobre firmado, cursor). El Worker no sortea, no cuenta y no firma nada: lo
    único que se le cree es lo que solo él ve (ASN, país, prefijo y hora de llegada);
  · el registro propio de nodos: la antigüedad y los días vistos son lo que ESTA autoridad vio, no lo que alguien diga;
  · la foto horaria de la piscina, encadenada y firmada;
  · los casos: comprobar el informe, sortear con drand (dos operadores que deben coincidir) y publicar los paneles;
  · los votos, el recuento, los vetos, la revisión humana del arranque y la reputación;
  · el canal «red» (`network.json`), que cada Arx vuelve a verificar antes de aplicar nada. Los ficheros se escriben en
    `--out` y, salvo `--no-publish`, se suben al relevo (`/network/v1/publish`): quien la aloje no necesita entrada.

Lo publicado va en índices firmados y páginas comprobadas por hash (el relevo guarda cada fichero en una fila de ≤ 1,9 MB):
`network-panels.json` e `network-pool.json` son el índice (firmado, con el sha256 de cada página) y `network-panels-<b>.json`
/ `network-pool-<k>.json` las páginas, que no van firmadas: el índice firma los bytes exactos de cada una. Los paneles se
reparten por cubo (`jury.bucket`): cada Arx baja solo la página de su llave y las de los case_id de sus propios informes.
La piscina es solo para auditar: `authority.py pool` baja todas las páginas, las junta y comprueba la raíz y el tamaño.

Todo lo firmado lleva `ctx` y `net`. La llave nunca se imprime ni sale de la máquina. Solo la biblioteca estándar.

Uso:  authority.py run --state DIR --worker URL --key FILE --delegation FILE --out DIR --net prod|lab [--once]
                       [--no-publish] [--canary-zone ZONA]... [--canary-pow-bits N]
                       [--cf-dns-token FILE --cf-zone-tag TAG]
      authority.py status|rewind --state DIR           authority.py pool --state DIR [--source DIR|URL] [--master HEX]
      authority.py approve CASO --state DIR            authority.py reject CASO --reason TEXTO --state DIR
      authority.py review CASO --state DIR --file FICHERO      un caso con vetos, para firmarlo en la Mac de quien revisa
      authority.py approve CASO --state DIR --review FICHERO   y aplicar lo que firmó (tools/vaccines/feed.py review)
"""
from __future__ import annotations

import argparse
import base64
import calendar
import collections
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "src"), HERE]

import attest_roots  # noqa: E402
import overrule  # noqa: E402
import publiclog  # noqa: E402
import relaycopy  # noqa: E402
from arx import attest, attest_aws, attest_x509, consensus, ed25519, jury, relaylog, sealbox, tpmek, x509min  # noqa: E402

HOUR, DAY = 3600, 86400
CYCLE_S = 600
EXPORT_PATH = "/network/v1/export"
PUBLISH_PATH = "/network/v1/publish"
PUT_PATH, PREPARE_PATH = "/network/v1/put", "/network/v1/prepare"   # 0.1.3: el documento va en crudo detrás del sobre
PREPARE_CASES = 8                    # los casos de cada trozo que el relevo comprueba antes de publicar un índice
PREPARE_AGAIN, PREPARE_CALLS = 12, 120   # peticiones por trozo y por índice; lo que quede, en el ciclo siguiente
PUBLISH_REFRESH_S = 6 * 3600          # aunque nada cambie: si el relevo pierde lo guardado, vuelve en horas
MAX_FEED_BYTES = 800_000              # lo que ocupa cada página del feed: el relevo comprueba una llena en una petición
MAX_ITEMS = 200                       # y sus resultados: los hosts leen como mucho estos (vaccines.NETWORK_MAX_ITEMS)
FEED_PAGES = 128                      # páginas del feed (vaccines.NETWORK_MAX_PAGES)
FEED_WAIT_S = 14 * DAY                # lo que un resultado aprobado espera a publicarse
FEED_FAILS = 3                        # páginas que pueden fallar en un ciclo antes de dejar el resto para el siguiente
URGENCY = {"c2": 0, "beacon": 1, "origin": 2, "repeat": 3}
FIRST_PAGE = ("c2", "beacon")         # tienen reservada una cuarta parte de la primera página, la única que lee un Arx < 0.1.3
OVERRULE_ROOM = 1024                  # lo que ocupa, como mucho, la firma de quien revisó un caso con vetos
PAGE = 500
MAX_PAGES = 200                      # por ciclo: lo que no quepa, al siguiente (el cursor no se pierde)
MAX_RESPONSE = 32 * 1024 * 1024
MAX_PAYLOAD = 24 * 1024              # un informe: el Worker ya no admite más de 16 KB
BEAT_GRACE_H = 2                     # el latido de la hora h cuenta si se ve antes de h + 2 h
ADMIT_MIN, ADMIT_SHARE = 5, 0.02     # cupo de altas de jurados al día: max(5, 2 % de la piscina)
DRAWS_PER_NODE = 10                  # cupo diario de sorteos: ≤ piscina × 10 / n / 2
SUSPEND_AFTER, SUSPEND_WINDOW, SUSPEND_FOR = 2, 30 * DAY, 30 * DAY
DRAND_URLS = ("https://drand.cloudflare.com/{chain}/public/{round}", "https://api.drand.sh/{chain}/public/{round}")
DRAND_GIVE_UP_S = HOUR
PURGE_TARGET_S = 30 * DAY            # objetivos de los casos rechazados
KEEP_S = 90 * DAY                    # casos, fotos y nodos sin latido
DELEGATION_WARN = timedelta(days=5)
MAX_DELEGATION = timedelta(days=30)
# la pública maestra que lleva cada Arx (vaccines.ASL_PUBKEY): la delegación tiene que estar firmada con su privada
PAGE_MAX = 1_500_000                  # toda página pesa menos que esto (estricto); el relevo admite 1,9 MB por fichero
PANELS_PAGE, POOL_PAGE = "network-panels-{}.json", "network-pool-{}.json"
_PAGE_FILE = re.compile(r"(?:network-(panels|pool)|(canary)|network)-([1-9][0-9]*)\.json")
# 0.1.2 · canarios con eco externo (DevelopDocs/coord/0.1.2-canarios-diseno.md): el relevo sella cada eco para la caja de
# su canario; aquí se exporta (sin poder abrir nada), se firma el índice y se publica por cubos del tid
CANARY_EXPORT_PATH = "/canary/v1/export"
CANARY_DNS_PATH = "/canary/v1/dns"
CANARY_INDEX, CANARY_PAGE = "canary.json", "canary-{}.json"
CANARY_KEEP_S = 7 * DAY               # lo que guarda el relevo; un host que vuelve tras una semana ya no los ve
CANARY_SEALED_MAX = 2048
CANARY_DNS_EVERY_S = 300
CANARY_DNS_GAP_S = 60                 # A y AAAA del mismo nombre en el mismo minuto: un eco
CANARY_RESIGN_S = HOUR                # H8: el índice se refirma cada hora aunque nada cambie (frescura en cada host)
CANARY_DNS_BATCH = 500                # H14: un lote firmado de tid por petición; el relevo dice cuántos trató
CANARY_POW_BITS = 20
CANARY_TICKETS_WEEK = 32              # R1: tickets ciegos por nodo y semana (cada uno, un canario nuevo sin trabajo)
CANARY_TICKETS_PATH = "/canary/v1/tickets"
CANARY_PUBLISH_PATH = "/canary/v1/publish"   # W2: el relevo del eco puede ser otro Worker (otra cuenta)
TICKET_KEY_FILE = "canary-tickets.key"
CF_GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
_HID = re.compile(r"[0-9a-f]{32}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
MASTER_PUBKEY = "27f571fdc377b08b6291f42997ce42f31c3686cfbff2aa17a44c9a812f1d4e03"
NEVER_BLOCK_FILE = os.path.join(HERE, "never-block.txt")
MANUAL_NEVER_BLOCK = "never-block.local.txt"
OWN_HOSTS = ("telemetry.adsyslabs.com", "drand.cloudflare.com", "api.drand.sh")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SIGNATURE = re.compile(r"[0-9a-f]{64,256}")


@dataclass(frozen=True)
class Policy:
    juror_age: int
    reporter_age: int
    seen_days: int            # días vistos exigidos al jurado…
    seen_window: int          # …de los últimos tantos
    seen_within: int          # y visto hace como mucho esto
    admit_every: int          # el periodo del cupo de altas de jurados
    beacon_obs_age: int = 30 * DAY   # revisión (Sybil): antigüedad para que un beacon_here propio cuente


PROD = Policy(14 * DAY, 7 * DAY, 10, 14, DAY, DAY)
# laboratorio: 10 minutos de antigüedad y, también en minutos, el cupo de altas (si no, un laboratorio no juntaría un
# jurado en su sesión). Solo con --net lab
LAB = Policy(10 * 60, 10 * 60, 1, 14, DAY, 60, 10 * 60)

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(node TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  beat_at INTEGER NOT NULL, x25519 TEXT NOT NULL, ai INTEGER NOT NULL, participate INTEGER NOT NULL, version TEXT,
  asn INTEGER, country TEXT, prefix_h TEXT, admitted INTEGER, suspended_until INTEGER NOT NULL DEFAULT 0,
  net_since INTEGER NOT NULL DEFAULT 0, att_state TEXT NOT NULL DEFAULT 'unverified', att_provider TEXT,
  att_country TEXT, att_inst TEXT, att_why TEXT);
CREATE TABLE IF NOT EXISTS seen_days(node TEXT NOT NULL, day INTEGER NOT NULL, PRIMARY KEY(node, day));
CREATE TABLE IF NOT EXISTS pools(h INTEGER PRIMARY KEY, root TEXT NOT NULL, prev TEXT NOT NULL, size INTEGER NOT NULL,
  asns INTEGER NOT NULL, entries TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(case_id TEXT PRIMARY KEY, node TEXT NOT NULL, report_hash TEXT NOT NULL,
  at INTEGER NOT NULL, seen_at INTEGER NOT NULL, target TEXT, kind TEXT, reporter TEXT, status TEXT NOT NULL,
  report TEXT, reason TEXT, drawn_at INTEGER, round INTEGER, randomness TEXT, pool_h INTEGER, pool_root TEXT, pool_size INTEGER,
  pool_asns INTEGER, n INTEGER, panel TEXT, recused TEXT, deadline INTEGER, approved_at INTEGER, drand_failed_at INTEGER,
  corroboration TEXT, published_at INTEGER, feed_page INTEGER, item TEXT);
CREATE INDEX IF NOT EXISTS cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS cases_target ON cases(target);
CREATE TABLE IF NOT EXISTS votes(case_id TEXT NOT NULL, juror TEXT NOT NULL, verdict TEXT NOT NULL, body TEXT NOT NULL,
  sealed TEXT NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY(case_id, juror));
CREATE TABLE IF NOT EXISTS canary_echoes2(pubid TEXT NOT NULL, hid TEXT NOT NULL, sealed TEXT NOT NULL,
  at INTEGER NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY(pubid, hid));
CREATE TABLE IF NOT EXISTS canary_drops(pubid TEXT NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL,
  seen_at INTEGER NOT NULL, PRIMARY KEY(pubid, day));
CREATE TABLE IF NOT EXISTS canary_tickets(node TEXT NOT NULL, h TEXT NOT NULL, sig TEXT NOT NULL, at INTEGER NOT NULL,
  sent INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(node, h));
CREATE TABLE IF NOT EXISTS penalties(node TEXT NOT NULL, case_id TEXT NOT NULL, why TEXT NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY(node, case_id, why));
CREATE TABLE IF NOT EXISTS overruled(case_id TEXT PRIMARY KEY, sealed TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS obs(node TEXT NOT NULL, at INTEGER NOT NULL, root TEXT NOT NULL, rx_at INTEGER NOT NULL,
  PRIMARY KEY(node, at));
CREATE TABLE IF NOT EXISTS ek_challenges(node TEXT NOT NULL, id TEXT NOT NULL, ek_h TEXT NOT NULL, name TEXT NOT NULL,
  secret TEXT NOT NULL, blob TEXT NOT NULL, hidden TEXT NOT NULL, created INTEGER NOT NULL, answered INTEGER,
  PRIMARY KEY(node, id));
"""
# 0.1.2 · lim-confianza (L3-3): `obs` guarda el compromiso de las series de latidos que cada nodo publica en su latido
# (beaconstats), con la hora de llegada al relevo. Un beacon_here solo cuenta si su serie estaba comprometida ANTES de
# que la autoridad viera el caso (inventarla después ya no vale). Se guardan 4 días.
OBS_KEEP_S = 4 * DAY
# estados de un caso: waiting (esperando su sorteo) → drawn (jurado votando) → approved | escalated | rejected


def _item_ttl(kind: str) -> int:
    return jury.BEACON_ITEM_TTL_S if kind == "beacon" else jury.ITEM_MAX_TTL_S


def _iso(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _log(message: str) -> None:
    print(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {message}", flush=True)


def _hex64(v) -> bool:
    return isinstance(v, str) and bool(_HEX64.fullmatch(v))


def _int(v, lo: int, hi: int) -> bool:
    return type(v) is int and lo <= v <= hi


def _envelope(raw) -> dict:
    """El sobre firmado de una fila del export: texto JSON o ya el objeto."""
    obj = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(obj, dict):
        raise ValueError("envelope")
    return obj


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http(url: str, data: bytes | None = None, timeout: int = 30, more: dict | None = None) -> bytes:
    headers = {"User-Agent": "arx-authority", **({"Content-Type": "application/json"} if data is not None else {}),
               **(more or {})}
    with _OPENER.open(urllib.request.Request(url, data=data, headers=headers), timeout=timeout) as r:  # noqa: S310
        body = r.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise ValueError("response too large")
    return body


# ── lo publicado, en páginas ─────────────────────────────────────────────────
def _canonical(obj) -> bytes:
    """Como `jury.canonical` (claves ordenadas, sin espacios) pero solo ASCII: el relevo recibe el cuerpo como texto ASCII,
    y para lo que publica la autoridad (hex, enteros, IP, códigos) son los mismos bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


# lo que pesa una página de la piscina sin entradas, en el peor caso (h y página con todos sus dígitos)
POOL_PAGE_OVERHEAD = len(_canonical({"ctx": "arx-pool-page-v1", "net": "prod", "h": 2 ** 40, "page": 256, "entries": []}))


def pool_entry_problem(entry, limit: int | None = None) -> str | None:
    """Por qué una entrada no puede ir en la foto de la piscina, o None. Los límites son los que ya exige el latido
    (ASN, país de hasta 8 caracteres, prefijo de hasta 128) y que quepa sola en una página: una foto nunca lleva una
    página fuera de tope, y lo que no vale se queda fuera de la foto (con registro) en vez de romperla."""
    limit = PAGE_MAX if limit is None else limit
    if not isinstance(entry, dict) or set(entry) - {"v"} != set(jury.POOL_FIELDS) \
            or ("v" in entry and entry["v"] not in jury.VERIFIED):
        return "fields"
    if not (_hex64(entry["node"]) and _hex64(entry["x25519"])):
        return "key"
    if not _int(entry["asn"], 0, 2**32):
        return "asn"
    if not (isinstance(entry["country"], str) and 0 < len(entry["country"]) <= 8
            and isinstance(entry["prefix_h"], str) and 0 < len(entry["prefix_h"]) <= 128):
        return "network"
    if POOL_PAGE_OVERHEAD + len(_canonical(entry)) >= limit:
        return "size"
    return None


def _splice(head: bytes, key: str, items: list[bytes]) -> bytes:
    """El JSON canónico de `head` (con `key` vacía) con `items` ya codificados dentro de `key`: los mismos bytes que
    daría `jury.canonical` con la lista llena, sin volver a codificar cada elemento en cada página en que va."""
    empty = f'"{key}":[]'.encode()
    before, after = head.split(empty)
    return before + f'"{key}":['.encode() + b",".join(items) + b"]" + after


def canary_pages(entries: list[dict], net: str, drops: list[dict] | None = None,
                 limit: int | None = None) -> tuple[int, list[bytes], int]:
    """0.1.2 · canarios: los ecos (y los descartes de cada canario) repartidos por el cubo de su pubid: `(cubos, páginas,
    dejados fuera)`. Las páginas NO llevan serial (H9): una página sin cambios tiene el mismo sha256 en cada índice y los
    hosts no la vuelven a bajar. La menor cantidad de cubos (1 a 256) con páginas por debajo de `limit`; si ni con 256,
    fuera los ecos más viejos hasta que quepa (nunca se deja de publicar). JSON canónico, por (pubid, hid)."""
    limit = PAGE_MAX if limit is None else limit
    encoded = [(e, _canonical(e)) for e in sorted(entries, key=lambda e: (e["pubid"], e["hid"]))]
    drops = sorted(drops or [], key=lambda d: (d["pubid"], d["day"]))

    def head(b: int, buckets: int) -> bytes:
        return _canonical({"ctx": "arx-canary-page-v2", "net": net, "bucket": b, "buckets": buckets, "echoes": [],
                           "drops": [d for d in drops if jury.bucket(d["pubid"], buckets) == b]})

    def layout(items, buckets: int) -> list[list[bytes]]:
        pages: list[list[bytes]] = [[] for _ in range(buckets)]
        for e, raw in items:
            pages[jury.bucket(e["pubid"], buckets)].append(raw)
        return pages

    def fits(pages, buckets: int) -> bool:
        return all(len(head(b, buckets)) + sum(len(r) for r in p) + max(0, len(p) - 1) < limit
                   for b, p in enumerate(pages))

    held = 0
    for buckets in jury.BUCKETS:
        pages = layout(encoded, buckets)
        if fits(pages, buckets):
            break
    else:
        newest = sorted(encoded, key=lambda x: (-x[0]["at"], x[0]["pubid"], x[0]["hid"]))
        while newest and not fits(layout(newest, buckets), buckets):
            newest = newest[:max(0, len(newest) - max(1, len(newest) // 20))]
        held = len(encoded) - len(newest)
        keep = {id(x[1]) for x in newest}
        pages = layout([x for x in encoded if id(x[1]) in keep], buckets)
    return buckets, [_splice(head(b, buckets), "echoes", p) for b, p in enumerate(pages)], held


def _cf_http(url: str, data: bytes, token: str, timeout: int = 30) -> bytes:
    """La API GraphQL de Cloudflare (solo lectura de analítica). El token nunca se imprime ni se guarda en el estado."""
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {token}", "User-Agent": "arx-authority"})
    with _OPENER.open(req, timeout=timeout) as r:
        raw = r.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    return raw


def panel_pages(panels: list[dict], net: str, serial: int, limit: int | None = None) -> tuple[int, list[bytes], int]:
    """Los paneles abiertos, repartidos en páginas: `(cubos, páginas, retenidos)`.

    Cada caso va a la página del cubo de cada uno de sus jurados y a la de su case_id (así quien informa encuentra el suyo
    sin publicar quién es). Se toma la menor cantidad de cubos (potencia de 2, de 1 a 256) con la que todas las páginas
    pesan menos de `limit` bytes. Si ni con 256, se queda con 256 y retiene los casos de plazo más lejano hasta que quepa:
    `retenidos` dice cuántos. Nunca deja la publicación sin hacer. Las páginas son JSON canónico, casos por case_id."""
    limit = PAGE_MAX if limit is None else limit
    encoded = {p["case_id"]: _canonical(p) for p in panels}

    def head(b: int, buckets: int) -> bytes:
        return _canonical({"ctx": "arx-panels-page-v1", "net": net, "serial": serial, "bucket": b, "buckets": buckets,
                           "panels": []})

    def layout(cases: list[dict], buckets: int) -> list[list[str]]:
        pages: list[list[str]] = [[] for _ in range(buckets)]
        for p in sorted(cases, key=lambda p: p["case_id"]):
            for b in {jury.bucket(m["node"], buckets) for m in p["panel"]} | {jury.bucket(p["case_id"], buckets)}:
                pages[b].append(p["case_id"])
        return pages

    def fits(pages: list[list[str]], buckets: int) -> bool:
        return all(len(head(b, buckets)) + sum(len(encoded[c]) for c in ids) + max(0, len(ids) - 1) < limit
                   for b, ids in enumerate(pages))

    held = 0
    for buckets in jury.BUCKETS:
        pages = layout(panels, buckets)
        if fits(pages, buckets):
            break
    else:
        ordered = sorted(panels, key=lambda p: (p["deadline"], p["case_id"]))
        low, high = 0, len(ordered) - 1            # el más largo que cabe de los de plazo más cercano
        while low < high:
            middle = (low + high + 1) // 2
            if fits(layout(ordered[:middle], buckets), buckets):
                low = middle
            else:
                high = middle - 1
        held = len(ordered) - low
        pages = layout(ordered[:low], buckets)
    return buckets, [_splice(head(b, buckets), "panels", [encoded[c] for c in ids]) for b, ids in enumerate(pages)], held


def pool_pages(entries: list[dict], net: str, h: int, limit: int | None = None) -> list[bytes]:
    """La foto de la piscina en trozos de menos de `limit` bytes, en el orden en que vienen (el de llave). Solo para auditar.
    Más de 256 páginas no caben en lo que el relevo publica: ValueError (mejor no publicar que publicar a medias)."""
    limit = PAGE_MAX if limit is None else limit
    encoded = [_canonical(e) for e in entries]

    def head(k: int) -> bytes:
        return _canonical({"ctx": "arx-pool-page-v1", "net": net, "h": h, "page": k, "entries": []})

    chunks: list[list[bytes]] = [[]]
    used = len(head(1))
    for item in encoded:
        if POOL_PAGE_OVERHEAD + len(item) >= limit:              # ni sola cabe: nunca una página fuera de tope
            raise ValueError(f"a pool entry of {len(item)} bytes does not fit a page of less than {limit}")
        if chunks[-1] and used + len(item) + len(chunks[-1]) >= limit:    # lo que ya hay + una coma por cada una + la nueva
            chunks.append([])
            used = len(head(len(chunks)))
        chunks[-1].append(item)
        used += len(item)
    if len(chunks) > jury.BUCKETS[-1]:
        raise ValueError(f"the pool needs {len(chunks)} pages of {limit} bytes (at most {jury.BUCKETS[-1]})")
    return [_splice(head(k), "entries", chunk) for k, chunk in enumerate(chunks, 1)]


def audit_pool(read, master: str = MASTER_PUBKEY, now: float | None = None, expect_net: str | None = None) -> dict:
    """Audita la foto de la piscina publicada: baja el índice y todas las páginas con `read(nombre) -> bytes`, comprueba
    la delegación, la firma del índice y el hash de cada página, las junta y comprueba el orden, el tamaño y la raíz.
    Devuelve un resumen; si algo no cuadra, ValueError que dice qué."""
    when = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)

    def fetch(name: str, what: str) -> bytes:
        try:
            return read(name)
        except (OSError, ValueError) as e:
            raise ValueError(f"{what} unreadable ({name}: {type(e).__name__})") from None

    try:
        outer = json.loads(fetch("network-pool.json", "the index"))
        delegation = consensus.unseal(outer["delegation"], master)
        start = consensus._parse(delegation.get("not_before")) if delegation else None
        end = consensus._parse(delegation.get("not_after")) if delegation else None
        if not delegation or delegation.get("kind") != "network-delegation" or not start or not end \
                or end - start > MAX_DELEGATION or not start <= when <= end:
            raise ValueError("the delegation is not one of the master key in force")
        index = consensus.unseal(outer["pool"], delegation["network_key"])
        if not index:
            raise ValueError("the index is not signed by the delegated key (signature)")
    except (KeyError, TypeError, AttributeError) as e:
        raise ValueError(f"index malformed ({type(e).__name__})") from None
    net = index.get("net")
    if net not in jury.NETS or net != delegation.get("net") or expect_net not in (None, net):
        raise ValueError(f"the index is of net {net}, not the one expected (net)")
    pages, size = index.get("pages"), index.get("size")
    if (index.get("ctx"), index.get("kind")) != ("arx-pool-v1", "network-pool") or not isinstance(pages, list) \
            or not 1 <= len(pages) <= jury.BUCKETS[-1] or not all(_hex64(d) for d in pages) \
            or not _int(size, 0, 2**32) or not _int(index.get("h"), 0, 2**40) or not _hex64(index.get("pool_root")):
        raise ValueError("index malformed")
    entries: list[dict] = []
    for k, digest in enumerate(pages, 1):
        raw = fetch(POOL_PAGE.format(k), f"page {k}")
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"page {k} does not match the hash its index signs")
        try:
            page = json.loads(raw)
            ok = (page["ctx"], page["net"], page["h"], page["page"]) == ("arx-pool-page-v1", net, index["h"], k) \
                and isinstance(page["entries"], list)
        except (ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            raise ValueError(f"page {k} is not a page of this snapshot")
        entries += page["entries"]
    keys = [e.get("node") if isinstance(e, dict) else None for e in entries]
    if not all(_hex64(k) for k in keys) or any(a >= b for a, b in zip(keys, keys[1:], strict=False)):
        raise ValueError("entries out of key order (order)")
    if len(entries) != size:
        raise ValueError(f"the pages hold {len(entries)} entries, the index says {size} (size)")
    if jury.pool_root(entries) != index["pool_root"]:
        raise ValueError("the entries do not make the pool_root the index signs (root)")
    return {"ok": True, "net": net, "h": index["h"], "size": size, "asns": index.get("asns"), "pages": len(pages),
            "pool_root": index["pool_root"], "serial": index.get("serial"), "issued": index.get("issued")}


# ── nunca bloquear ───────────────────────────────────────────────────────────
class NeverBlock:
    """Direcciones que el canal «red» no publica jamás, aunque un jurado las confirme: resolvers, raíz, CDN, lo propio."""

    def __init__(self, nets: list):
        self.nets = nets

    @classmethod
    def load(cls, files, hosts=(), resolve=socket.getaddrinfo) -> NeverBlock:
        nets = []
        for path, required in files:
            try:
                with open(path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except FileNotFoundError:
                if required:
                    raise
                continue
            for number, line in enumerate(lines, 1):
                entry = line.split("#", 1)[0].strip()
                if not entry:
                    continue
                try:
                    nets.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:  # una errata no puede dejar sin protección lo que se quiso proteger
                    raise ValueError(f"{path}:{number}: neither an address nor a network") from None
        for host in hosts:
            try:
                for info in resolve(host, 443, proto=socket.IPPROTO_TCP):
                    nets.append(ipaddress.ip_network(info[4][0].split("%")[0]))
            except (OSError, ValueError):
                _log(f"never-block: {host} did not resolve this time")
        return cls(nets)

    def __contains__(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        mapped = getattr(address, "ipv4_mapped", None)
        return any(a.version == n.version and a in n for a in (address, mapped) if a is not None for n in self.nets)


# ── estado ───────────────────────────────────────────────────────────────────
class Store:
    def __init__(self, directory: str):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.directory = directory
        path = os.path.join(directory, "authority.db")
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        if not any(c["name"] == "net_since" for c in self.db.execute("PRAGMA table_info(nodes)")):
            # un estado anterior a la red estable (rc11): nadie pierde lo que ya tenía, su red cuenta desde su alta
            self.db.execute("ALTER TABLE nodes ADD COLUMN net_since INTEGER NOT NULL DEFAULT 0")
            self.db.execute("UPDATE nodes SET net_since = first_seen")
        if not any(c["name"] == "corroboration" for c in self.db.execute("PRAGMA table_info(cases)")):
            # 0.1.2 · el jurado de latidos: los informes que corroboran un caso «beacon» (case_id y hash)
            self.db.execute("ALTER TABLE cases ADD COLUMN corroboration TEXT")
        if not any(c["name"] == "item" for c in self.db.execute("PRAGMA table_info(cases)")):
            # 0.1.3 · las páginas del feed: lo ya aprobado cuenta como publicado entonces, y conserva su caducidad
            for column, kind in (("published_at", "INTEGER"), ("feed_page", "INTEGER"), ("item", "TEXT")):
                self.db.execute(f"ALTER TABLE cases ADD COLUMN {column} {kind}")
            self.db.execute("UPDATE cases SET published_at = approved_at WHERE status = 'approved'")
        have = {c["name"] for c in self.db.execute("PRAGMA table_info(nodes)")}
        for column, kind in (("att_state", "TEXT NOT NULL DEFAULT 'unverified'"), ("att_provider", "TEXT"),
                             ("att_country", "TEXT"), ("att_inst", "TEXT"), ("att_why", "TEXT")):
            if column not in have:   # rc12: nodo verificado (antes de él, todos «sin verificar»)
                self.db.execute(f"ALTER TABLE nodes ADD COLUMN {column} {kind}")

    def close(self) -> None:
        self.db.close()

    @contextlib.contextmanager
    def tx(self):
        """Una transacción de escritura. Nunca se hace red dentro: la CLI (`approve`) escribe a la vez que el bucle."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def one(self, sql: str, *args):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, *args) -> list:
        return self.db.execute(sql, args).fetchall()

    def meta(self, key: str, default=None):
        row = self.one("SELECT v FROM meta WHERE k = ?", key)
        return json.loads(row[0]) if row else default

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                        (key, json.dumps(value)))


# ── la autoridad ─────────────────────────────────────────────────────────────
class Authority:
    def __init__(self, state: str, net: str | None = None, *, worker: str = "", secret: bytes | None = None,
                 delegation: str = "", out: str = "", master: str = MASTER_PUBKEY,
                 never_block: str = NEVER_BLOCK_FILE, relay_publish: bool = True, clock=time.time, post=None, get=None,
                 resolve=socket.getaddrinfo, log=_log, attest_secret: bytes | None = None, attest_judge=None,
                 revocations: str = "", reviewer: str = "", canary_zone: str | list = "", cf_dns: dict | None = None, cf_post=None,
                 canary_pow_bits: int = CANARY_POW_BITS, ticket_key: dict | None = None, canary_worker: str = "", get_auth=None):
        self.worker = worker.rstrip("/")
        self.store = Store(state)
        try:
            with self.store.tx():
                stored = self.store.meta("net")
                if net and stored and stored != net:  # un estado de laboratorio no alimenta la red real, ni al revés
                    raise ValueError(f"this state belongs to net {stored}, not {net}")
                self.net = net or stored
                if self.net not in jury.NETS:
                    raise ValueError("net must be prod or lab")
                if self.worker and self.net == "prod" and not self.worker.startswith("https://"):
                    raise ValueError("the production worker must be https")
                self.store.set_meta("net", self.net)
        except BaseException:
            self.store.close()
            raise
        self.policy = LAB if self.net == "lab" else PROD
        self.secret = secret
        self.pub = ed25519.public_key(secret).hex() if secret else ""
        self.delegation_path, self.out, self.master = delegation, out, master
        self.reviewer_path = reviewer         # 0.1.3 (B69): la delegación de la llave de quien revisa los casos con vetos
        self.revocations_path = revocations   # 0.1.2, 02-H6: la lista de la maestra, tal cual, dentro de network.json
        self.never_block_file, self.resolve, self.relay_publish = never_block, resolve, relay_publish
        self.clock, self.log = clock, log
        self.post = post or (lambda url, body: http(url, body))
        self.get = get or (lambda url: http(url, timeout=15))
        self._never: NeverBlock | None = None
        self.public_log = publiclog.PublicLog(self.store, self.net, self.worker, self.get, clock, log)   # 0.1.3 (B69)
        self.copies = relaycopy.Copies(self.store, self.public_log, self.net, self.worker, self.post, secret, self.pub,
                                       clock, log)
        # rc12: la llave X25519 con la que los nodos cifran su prueba de instancia (solo la autoridad la abre)
        self.attest_secret = attest_secret if attest_secret is not None else load_or_create_attest_key(
            os.path.join(state, ATTEST_KEY_FILE))
        self.attest_pub = sealbox.x25519(self.attest_secret, sealbox.BASE).hex()
        self.attest_judge = attest_judge or attest.assess
        # 0.1.3 (B68): lo que las cadenas piden de fuera (autoridades intermedias, raíces de Oracle)
        self.get_auth = get_auth or (lambda url, headers: http(url, timeout=15, more=headers))
        self.roots = {k: x509min.load(map(base64.b64decode, getattr(attest_roots, k.upper())))
                      for k in ("azure", "alibaba", "tpm")}
        # 0.1.2 · canarios: la zona del eco (vacía = sin canal de ecos) y, opcional, la analítica DNS de esa zona
        from arx.modules import canaryecho
        zones = [canary_zone] if isinstance(canary_zone, str) else list(canary_zone or [])
        zones = [z for z in zones if z]
        if any(not canaryecho.valid_zone(z) for z in zones) or len(zones) > 16:
            raise ValueError("--canary-zone is not a valid DNS name")
        if not 0 <= int(canary_pow_bits) <= 28:
            raise ValueError("--canary-pow-bits goes from 0 to 28")
        # H10/R4: varias zonas neutras; cada host reparte sus cebos entre ellas (HMAC de su llave)
        self.canary_zones, self.canary_zone = zones, (zones[0] if zones else "")
        self.cf_dns, self.canary_pow_bits = cf_dns, int(canary_pow_bits)
        self._tkey = ticket_key
        # W2: el relevo del eco (otro Worker, quizá otra cuenta); sin decirlo, el mismo que el de la red (Workers Paid)
        self.canary_worker = (canary_worker or worker).rstrip("/")
        if self.canary_worker and self.net == "prod" and not self.canary_worker.startswith("https://"):
            raise ValueError("the production canary relay must be https")
        # X3: va en el índice firmado (los hosts dan de alta ahí); un nombre dentro de una zona del eco sería un disparo
        relay_host = (urllib.parse.urlsplit(self.canary_worker).hostname or "").lower() if self.canary_worker else ""
        if any(relay_host == z or relay_host.endswith("." + z) for z in zones):
            raise ValueError("the canary relay cannot be inside an echo zone")
        self.cf_post = cf_post or _cf_http

    def close(self) -> None:
        self.store.close()

    # ── un ciclo ─────────────────────────────────────────────────────────────
    def cycle(self) -> None:
        self.load_never_block()
        self.refresh_jwks()      # fuera de toda transacción: la red nunca va dentro de una
        try:
            self.pull()
        except (OSError, ValueError, KeyError, TypeError) as e:  # el relevo caído no detiene lo que ya está en marcha
            self.log(f"pull failed: {type(e).__name__}: {e}")
        try:
            self.refresh_trust()   # lo que pidieron los latidos recién leídos; vale para los siguientes
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            self.log(f"trust not refreshed: {type(e).__name__}: {e}")
        if self.canary_zone:   # 0.1.2 · canarios: cada parte por su cuenta; ninguna para lo demás
            for step in (self.pull_canary, self.poll_dns, self.post_tickets):
                try:
                    step()
                except (OSError, ValueError, KeyError, TypeError) as e:
                    self.log(f"{step.__name__} failed: {type(e).__name__}: {e}")
        self.snapshot_pool()
        self.draw_due()
        self.close_due()
        self.publish()
        try:
            self.public_log.audit()
        except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
            self.log(f"public log not checked: {type(e).__name__}: {e}")
        try:
            self.copies.daily()
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.log(f"relay copy not taken (it is tried again in an hour): {type(e).__name__}: {e}")
        self.purge()
        with self.store.tx():
            self.store.set_meta("last_cycle", int(self.clock()))
        with open(os.path.join(self.store.directory, "last_cycle"), "w", encoding="ascii") as f:
            f.write(f"{int(self.clock())}\n")                              # para el healthcheck del contenedor

    def load_never_block(self) -> NeverBlock:
        hosts = list(OWN_HOSTS)
        if self.worker:
            hosts.append(self.worker.split("//", 1)[-1].split("/", 1)[0].split(":")[0])
        self._never = NeverBlock.load([(self.never_block_file, True),
                                       (os.path.join(self.store.directory, MANUAL_NEVER_BLOCK), False)],
                                      hosts=hosts, resolve=self.resolve)
        return self._never

    @property
    def never(self) -> NeverBlock:
        return self._never or self.load_never_block()

    # ── tirar del relevo ─────────────────────────────────────────────────────
    def _export(self, cursor: dict) -> dict:
        request = consensus.seal({"ctx": "arx-req-v1", "net": self.net, "path": EXPORT_PATH, "at": int(self.clock()),
                                  "node": self.pub, "cursor": cursor, "limit": PAGE}, self.secret)
        request["node"] = self.pub
        try:
            raw = self.post(self.worker + EXPORT_PATH, json.dumps(request).encode())
        except urllib.error.HTTPError as e:
            detail = e.read(200).decode(errors="replace") if e.fp else ""
            e.close()
            raise OSError(f"export answered {e.code} {detail}") from None
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("ok") is not True or not isinstance(data.get("more"), bool) \
                or any(not isinstance(data.get(k), list) for k in ("nodes", "reports", "votes")) \
                or not isinstance(data.get("cursor"), dict) \
                or any(not _int(data["cursor"].get(k), cursor.get(k, 0), 2**62) for k in cursor):
            raise ValueError("export: unexpected answer")
        return data

    def pull(self) -> None:
        cursor = self.store.meta("cursor") or {"nodes": 0, "reports": 0, "votes": 0, "samples": 0}
        for _page in range(MAX_PAGES):
            data = self._export(cursor)
            now = int(self.clock())
            with self.store.tx():
                # primero los latidos: quién puede informar depende de ellos
                for kind, handle in (("nodes", self._beat), ("reports", self._report), ("votes", self._vote)):
                    for row in data[kind]:
                        try:
                            handle(row, now)
                        except (ValueError, KeyError, TypeError) as e:  # una fila rota no atasca el resto
                            self.log(f"{kind}: row ignored ({type(e).__name__})")
                self.store.set_meta("cursor", data["cursor"])
            advanced, cursor = data["cursor"] != cursor, data["cursor"]
            if not data["more"] or not advanced:
                return

    def _beat(self, row: dict, now: int) -> str | None:
        """Un latido firmado. Devuelve por qué no cuenta, o None."""
        node = row["node"]
        if not _hex64(node) or not ed25519.valid_public(bytes.fromhex(node)):
            return "key"
        envelope = _envelope(row["env"])
        beat = consensus.unseal(envelope, node) if envelope.get("node") == node else None
        if not beat or beat.get("ctx") != "arx-beat-v1" or beat.get("net") != self.net or beat.get("node") != node:
            return "signature"
        at = beat.get("at")
        if not _int(at, 1_600_000_000, 4_000_000_000) or at > now + jury.CLOCK_SKEW_S:
            return "clock"
        if now >= (at // HOUR + BEAT_GRACE_H) * HOUR:
            return "late"
        if not _hex64(beat.get("x25519")) or not isinstance(beat.get("ai"), bool) \
                or not isinstance(beat.get("participate"), bool):
            return "fields"
        old = self.store.one("SELECT beat_at, asn, country, net_since FROM nodes WHERE node = ?", node)
        if old and at <= old["beat_at"]:
            return "replay"
        version = beat.get("version")
        asn, country, prefix = row.get("asn"), row.get("country"), row.get("prefix_h")
        values = (beat["x25519"], int(beat["ai"]), int(beat["participate"]),
                  version if isinstance(version, str) and len(version) <= 32 else "",
                  asn if _int(asn, 0, 2**32) else None,
                  country if isinstance(country, str) and 0 < len(country) <= 8 else None,
                  prefix if isinstance(prefix, str) and 0 < len(prefix) <= 128 else None)
        # la red estable es el ASN y el país: el /16 puede variar dentro del mismo ASN. Cambiar de uno (o dejar de
        # saberlo) reinicia la cuenta: la antigüedad que cuenta es la de latir desde la misma red
        same = old and (old["asn"], old["country"]) == (values[4], values[5])
        self.store.db.execute(
            "INSERT INTO nodes(node, first_seen, last_seen, beat_at, x25519, ai, participate, version, asn, country, "
            "prefix_h, net_since) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(node) DO UPDATE SET "
            "last_seen = excluded.last_seen, beat_at = excluded.beat_at, x25519 = excluded.x25519, ai = excluded.ai, "
            "participate = excluded.participate, version = excluded.version, asn = excluded.asn, "
            "country = excluded.country, prefix_h = excluded.prefix_h, net_since = excluded.net_since",
            (node, now, now, at, *values, old["net_since"] if same else now))
        self.store.db.execute("INSERT OR IGNORE INTO seen_days(node, day) VALUES(?, ?)", (node, now // DAY))
        if _hex64(beat.get("obs")):   # L3-3: con la hora del relevo, no la del nodo
            rx = row.get("rx_at")
            self.store.db.execute("INSERT OR IGNORE INTO obs(node, at, root, rx_at) VALUES(?, ?, ?, ?)",
                                  (node, at, beat["obs"], min(int(rx), now) if _int(rx, 0, 2**40) else now))
        if self.canary_zones and isinstance(beat.get("tickets"), list):   # 0.1.2 · canarios (R1)
            self._sign_tickets(node, beat["tickets"][:4], now)
        r = self._attest(beat, node, at, values[4], values[5])
        self.store.db.execute("UPDATE nodes SET att_state = ?, att_provider = ?, att_country = ?, att_inst = ?, "
                              "att_why = ? WHERE node = ?", (r["state"], r.get("provider"), r.get("country"),
                                                             r.get("inst_h"), str(r.get("why") or "")[:64], node))
        if isinstance(beat.get("log"), dict):   # 0.1.3 (B69): la cabeza del registro que ve ese nodo
            self.public_log.head(node, beat["log"].get("n"), beat["log"].get("head"), beat["log"].get("key"))
        return None

    # ── nodo verificado (rc12) ───────────────────────────────────────────────
    def refresh_jwks(self) -> None:
        """Las llaves públicas de Google para los tokens de identidad de sus VMs, como mucho cada JWKS_EVERY_S. Sin
        poder bajarlas se usan las guardadas; sin ninguna, un token de Google queda «sin verificar» (no se juzga)."""
        now = int(self.clock())
        cached = self.store.meta("google_jwks") or {}
        if now - int(cached.get("at") or 0) < JWKS_EVERY_S:
            return
        try:
            data = json.loads(self.get(attest.GOOGLE_JWKS_URL))
            keys = [k for k in data.get("keys") or [] if isinstance(k, dict) and k.get("kty") == "RSA"
                    and isinstance(k.get("kid"), str) and isinstance(k.get("n"), str) and isinstance(k.get("e"), str)]
        except (OSError, ValueError, AttributeError, TypeError):
            keys = []
        if keys:
            with self.store.tx():
                self.store.set_meta("google_jwks", {"at": now, "keys": keys[:16]})

    def _attest(self, beat: dict, node: str, at: int, asn, country) -> dict:
        """El juicio de la prueba de instancia de un latido (attest.assess). Solo se guarda lo derivado: el token, la
        cuenta o el proyecto nunca llegan al disco. Un sobre que no abre con esta llave (una llave anterior de la
        autoridad) no prueba nada: «sin verificar», no «mentira»."""
        sealed = beat.get("attest")
        if sealed is None:
            return {"state": "unverified", "why": "none"}
        try:
            if not isinstance(sealed, str) or len(sealed) > ATTEST_MAX_B64:
                raise ValueError("shape")
            blob = base64.b64decode(sealed, validate=True)
        except ValueError:
            return {"state": "invalid", "why": "shape"}
        try:
            plain = sealbox.open_from(self.attest_secret, blob, attest.attest_aad(self.net, node, at))
        except ValueError:
            return {"state": "unverified", "why": "sealed for another key"}
        try:
            att = attest_x509.unpack(plain)
        except (ValueError, RecursionError):
            return {"state": "unverified", "why": "not understood"}
        jwks = {"keys": (self.store.meta("google_jwks") or {}).get("keys") or []}
        more = {"trust": self._trust(node)} if isinstance(att, dict) and att.get("p") in attest_x509.PROVIDERS else {}
        r = self.attest_judge(att, self.net, node, at, asn, country, jwks=jwks, aws_certs=attest_aws.KEYS, **more)
        if r.get("answered"):
            self.store.db.execute("UPDATE ek_challenges SET answered = ? WHERE node = ? AND id = ? AND answered IS NULL",
                                  (int(self.clock()), node, r["answered"]))
        if isinstance(r.get("need"), dict):
            self._want(node, r["provider"], r["need"])
        return r

    # ── 0.1.3 (B68): con qué se juzgan Azure, Oracle, Alibaba y los TPM ──────
    def _trust(self, node: str) -> attest_x509.Trust:
        now = int(self.clock())
        return attest_x509.Trust(
            **self.roots,
            pool=x509min.load(base64.b64decode(c["der"]) for c in self.store.meta("trust_pool") or []),
            oracle={region: x509min.load(map(base64.b64decode, r["certs"]))
                    for region, r in (self.store.meta("oracle_roots") or {}).items()},
            ek=[{"id": r["id"], "ek": r["ek_h"], "secret": bytes.fromhex(r["secret"])} for r in self.store.all(
                "SELECT * FROM ek_challenges WHERE node = ? AND created > ?", node, now - EK_KEEP_S)])

    def _want(self, node: str, provider: str, need: dict) -> None:
        """Apunta lo que le faltó a un juicio. Dentro de la transacción del latido: la red, después (`refresh_trust`)."""
        now, want = int(self.clock()), self.store.meta("trust_want") or {}
        aia, oracle = want.setdefault("aia", {}), want.setdefault("oracle", {})
        if need.get("aia") and (node in aia or len(aia) < 32):
            aia[node] = {"url": need["aia"], "p": provider}
        elif need.get("ok") and need["oracle"] not in oracle:
            return                                            # nadie las ha pedido: las que hay valen
        elif need.get("oracle"):
            row = oracle.setdefault(need["oracle"], {"at": now, "get": {}})
            row["at"] = now
            if need.get("get") and (node in row["get"] or len(row["get"]) < 8):
                row["get"][node] = need["get"]
        elif need.get("ek"):
            self._challenge(node, need, now)
            return
        self.store.set_meta("trust_want", want)

    def _challenge(self, node: str, need: dict, now: int) -> None:
        """Un reto para el TPM de este nodo si no tiene uno en curso: sale en el índice firmado y solo lo abre ese chip."""
        last = self.store.one("SELECT created, answered FROM ek_challenges WHERE node = ? AND ek_h = ? AND name = ? "
                              "ORDER BY created DESC LIMIT 1", node, need["ek"], need["name"])
        if last and now - last["created"] < (EK_RENEW_S if last["answered"] else EK_RETRY_S):
            return
        if len(self._challenges(now)) >= EK_OPEN_MAX:
            return                                            # el índice no crece sin fin: en otro latido
        secret = os.urandom(32)
        try:
            blob, hidden = tpmek.make_credential(need["key"], bytes.fromhex(need["name"]), secret)
        except ValueError:                                    # una llave de otro tamaño
            return
        self.store.db.execute("INSERT INTO ek_challenges(node, id, ek_h, name, secret, blob, hidden, created) "
                              "VALUES(?,?,?,?,?,?,?,?)", (node, os.urandom(8).hex(), need["ek"], need["name"],
                                                          secret.hex(), attest_x509.b64(blob), attest_x509.b64(hidden), now))

    def _challenges(self, now: int) -> dict:
        """Los retos que se publican: los que nadie ha contestado aún."""
        return {r["node"]: {"id": r["id"], "b": r["blob"], "s": r["hidden"]} for r in self.store.all(
            "SELECT * FROM ek_challenges WHERE answered IS NULL AND created > ? ORDER BY created", now - EK_OPEN_S)}

    def _attest_extra(self) -> dict:
        """Lo que el índice firmado dice a los nodos para probar su identidad, además de la llave de la autoridad."""
        regions = sorted((self.store.meta("trust_want") or {}).get("oracle") or {})
        retos = self._challenges(int(self.clock()))
        return {"attest_more": list(attest_x509.PROVIDERS), **({"oci_roots_want": regions} if regions else {}),
                **({"ek": retos} if retos else {})}

    def refresh_trust(self) -> None:
        """Baja lo que los latidos dejaron pedido: las autoridades intermedias que faltaban (solo de los servidores de
        cada emisor y solo si acaban en una raíz fijada) y las raíces de Oracle de una región, con la petición que firmó
        un nodo de allí. Fuera de toda transacción."""
        want, now = self.store.meta("trust_want") or {}, int(self.clock())
        roots = {region: r for region, r in (self.store.meta("oracle_roots") or {}).items()
                 if now - r["at"] < 3 * ORACLE_ROOTS_S}      # de una región donde ya no queda nadie
        old = [region for region, r in roots.items() if now - r["at"] > ORACLE_ROOTS_S]
        if not want and not old:
            return
        pool = self.store.meta("trust_pool") or []
        failed = {u: t for u, t in (self.store.meta("trust_failed") or {}).items() if now - t < DAY}
        urls = {w["url"]: w["p"] for w in (want.get("aia") or {}).values() if w["url"] not in failed}
        for url, provider in list(urls.items())[:TRUST_URLS]:
            try:
                got = attest_x509.intermediate(self.get(url), provider, self.roots[provider],
                                               x509min.load(base64.b64decode(c["der"]) for c in pool), self.get, now)
            except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
                self.log(f"intermediate not read: {type(e).__name__}")
                got = []
            known = {c["der"] for c in pool}
            pool += [{"der": d} for d in map(attest_x509.b64, got) if d not in known]
            if not got:
                failed[url] = now
        regions = want.get("oracle") or {}
        for region in old:
            regions.setdefault(region, {"at": now, "get": {}})
        for region, row in list(regions.items()):
            tries = sorted((q for asked in row["get"].values() for q in asked), key=lambda q: abs(_http_date(q["d"]) - now))
            row["get"] = {}
            for q in tries[:TRUST_URLS]:
                if abs(_http_date(q["d"]) - now) > ORACLE_WINDOW_S:
                    break
                try:
                    found = _root_list(self.get_auth(f"https://{attest_x509.oracle_host(region)}"
                                                     f"{attest_x509.OCI_ROOTS_PATH}",
                                                     {"Date": q["d"], "Authorization": q["a"]}), now)
                except (OSError, ValueError, KeyError, TypeError) as e:
                    self.log(f"oracle roots of {region} not read: {type(e).__name__}")
                    continue
                if found:
                    roots[region] = {"at": now, "certs": found}
                    del regions[region]
                    self.log(f"oracle roots of {region}: {len(found)}")
                    break
            if region in regions and now - row["at"] > 7 * DAY:     # nadie de allí ha vuelto a pedirlas
                del regions[region]
        with self.store.tx():
            self.store.set_meta("trust_pool", pool[-64:])
            self.store.set_meta("trust_failed", dict(sorted(failed.items(), key=lambda kv: kv[1])[-256:]))
            self.store.set_meta("oracle_roots", roots)
            self.store.set_meta("trust_want", {"aia": {}, "oracle": regions})

    def _shown(self) -> set[str]:
        """Los proveedores que la piscina publicada puede nombrar. Los de 0.1.3, desde la fecha `relay_from` que firmó la
        maestra: antes hay versiones en la red que no los conocen, y con ellos les saldría otra raíz de la piscina."""
        return set(jury.VERIFIED) if self._two_signatures() else {"aws", "gcp"}

    def _two_signatures(self) -> bool:
        """¿Los Arx piden ya las dos firmas? (`relay_from`, en la delegación de la maestra)"""
        try:
            with open(self.delegation_path, encoding="utf-8") as f:
                d = consensus.unseal(json.load(f), self.master) or {}
        except (OSError, ValueError, TypeError):
            d = {}
        since = consensus._parse(d.get("relay_from")) if d.get("relay_from") else None
        return bool(since and since.timestamp() <= self.clock())

    def _reporter_ok(self, node: str, now: int) -> bool:
        row = self.store.one("SELECT * FROM nodes WHERE node = ?", node)
        return bool(row and row["att_state"] != "invalid" and now - row["first_seen"] >= self.policy.reporter_age
                    and now - row["net_since"] >= self.policy.reporter_age
                    and now - row["last_seen"] <= self.policy.seen_within and row["suspended_until"] <= now)

    def _beacon_reporter_ok(self, node: str, now: int) -> bool:
        """0.1.2 · el jurado de latidos: tres informes bastan para abrir un caso, así que quien informa de un latido
        tiene que tener la antigüedad de un jurado (no la de quien informa de un ataque que ya contuvo)."""
        row = self.store.one("SELECT first_seen, net_since FROM nodes WHERE node = ?", node)
        return bool(row and now - row["first_seen"] >= self.policy.juror_age
                    and now - row["net_since"] >= self.policy.juror_age)

    def _registered_network(self, node: str, attributes: dict) -> bool:
        row = self.store.one("SELECT asn, country FROM nodes WHERE node = ?", node)
        return bool(row and (row["asn"], row["country"]) == (attributes["asn"], attributes["country"]))

    def _report(self, row: dict, now: int) -> str | None:
        """Un informe del relevo: se guarda (aceptado a la espera de sorteo, o rechazado con su porqué)."""
        node, payload_b64, sig = row["node"], row["payload"], row["sig"]
        if not _hex64(node) or not isinstance(payload_b64, str) or not isinstance(sig, str) \
                or len(payload_b64) > MAX_PAYLOAD:
            return "malformed"
        payload = base64.b64decode(payload_b64, validate=True)
        case_id = jury.case_id(payload)
        if self.store.one("SELECT 1 FROM cases WHERE case_id = ?", case_id):
            return "duplicate"
        report = consensus.unseal({"payload": payload_b64, "sig": sig}, node)
        if report is None or report.get("node") != node:
            # no se guarda: no es de quien dice (y así no puede ocupar el case_id ni gastar el cupo de nadie)
            self.log(f"case {case_id[:12]} ignored: not signed by its reporter")
            return "signature"
        at, target, kind, reporter = now, None, None, None
        reason = jury.report_problem(report, self.net)
        if reason is None:
            at, target, kind = report["at"], report["target"]["value"], report["kind"]
            attributes = {"asn": row.get("asn"), "country": row.get("country"), "prefix_h": row.get("prefix_h")}
            received = row.get("rx_at")
            recent = self.store.one("SELECT COUNT(*) FROM cases WHERE node = ? AND seen_at > ?", node, now - DAY)[0]
            if not _int(received, 0, 4_000_000_000) or abs(received - at) > jury.CLOCK_SKEW_S \
                    or at > now + jury.CLOCK_SKEW_S:
                reason = "clock"
            elif now >= jury.draw_time(at) - jury.SEEN_BEFORE_S:
                reason = "late"
            elif not self._reporter_ok(node, now):
                reason = "reporter"
            elif kind == "beacon" and not self._beacon_reporter_ok(node, now):
                reason = "reporter"   # 0.1.2: un latido solo lo informa quien tiene la antigüedad de un jurado
            elif recent >= jury.MAX_REPORTS_PER_NODE_DAY:
                reason = "reporter_cap"
            elif target in self.never:
                reason = "never_block"
            elif not (_int(attributes["asn"], 0, 2**32) and attributes["country"] and attributes["prefix_h"]):
                reason = "attributes"  # sin ellos no se puede apartar del jurado a quien comparte su red
            elif not self._registered_network(node, attributes):
                # informa desde otra red que la de sus latidos (una VPN): el jurado se aparta por la red del informe y
                # así colaría a los de su red real. Solo cuentan el ASN y el país: el /16 puede variar dentro del ASN
                reason = "network"
            else:
                reporter = json.dumps({"node": node, **attributes})
        self.store.db.execute(
            "INSERT INTO cases(case_id, node, report_hash, at, seen_at, target, kind, reporter, report, status, reason) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, node, hashlib.sha256(payload).hexdigest(), at, now, target, kind, reporter,
             json.dumps(report) if target else None, "rejected" if reason else "waiting", reason))
        if reason:
            self.log(f"case {case_id[:12]} rejected: {reason}")
        return reason

    def _vote(self, row: dict, now: int) -> str | None:
        case_id, juror = row["case_id"], row["juror"]
        case = self.store.one("SELECT * FROM cases WHERE case_id = ? AND status = 'drawn'", case_id)
        if not case:
            return "no open case"
        if not _int(row.get("rx_at"), 0, 4_000_000_000) or row["rx_at"] > case["deadline"]:
            return "late"
        envelope = _envelope(row["sealed"])
        if envelope.get("node") != juror or juror not in {p["node"] for p in json.loads(case["panel"])}:
            return "outside the panel"
        if self.store.one("SELECT 1 FROM votes WHERE case_id = ? AND juror = ?", case_id, juror):
            return "already voted"                      # de cada jurado, el primero válido
        body = consensus.unseal(envelope, juror)
        target = {"type": "ip", "value": case["target"]}
        why = "signature" if body is None else jury.vote_problem(body, self.net, case_id, case["round"],
                                                                 case["pool_root"], target, juror, case["kind"])
        if why:
            self.log(f"case {case_id[:12]}: vote ignored ({why})")
            return why
        if body["verdict"] in ("confirm", "veto") and self._contradicts_report(case, body):
            # evidencia determinista: dice haber visto muestras que el informe firmado no lleva
            self.log(f"case {case_id[:12]}: vote ignored (its sample claims contradict the signed report)")
            self._strike(juror, case_id, "vote")
            return "contradicts the report"
        if body["verdict"] == "recuse":
            self._recuse(case, juror)
            return None
        self.store.db.execute("INSERT INTO votes(case_id, juror, verdict, body, sealed, seen_at) VALUES(?,?,?,?,?,?)",
                              (case_id, juror, body["verdict"], json.dumps(body), json.dumps(envelope), now))
        return None

    @staticmethod
    def _contradicts_report(case, body: dict) -> bool:
        listed = {x["sha256"] for x in json.loads(case["report"])["samples"]}
        seen, signals = body["sandbox"], set(body["signals"])
        return (any(x["sha256"] not in listed for x in seen)
                or "sample_malicious" in signals and not any(x["verdict"] == "malicious" for x in seen)
                or "sample_known_here" in signals and not listed)

    def _recuse(self, case, juror: str) -> None:
        """Una recusación firmada: se sortea de nuevo sin quien se recusa (el siguiente del mismo orden)."""
        recused = set(json.loads(case["recused"] or "[]")) | {juror}
        entries = json.loads(self.store.one("SELECT entries FROM pools WHERE h = ?", case["pool_h"])["entries"])
        prior = [p["node"] for p in json.loads(case["panel"] or "[]")]   # conservar a los demás en su sitio
        corr = [c["case_id"] for c in json.loads(case["corroboration"] or "[]")] if case["corroboration"] else []
        panel = jury.draw(case["case_id"], case["round"], case["randomness"], entries, json.loads(case["reporter"]),
                          case["n"], recused=recused, net=self.net, keep=prior, others=self._corroborators(corr))
        if panel is None:
            self._close(case["case_id"], "rejected", "no_jury")
            return
        self.store.db.execute("UPDATE cases SET panel = ?, recused = ? WHERE case_id = ?",
                              (json.dumps(panel), json.dumps(sorted(recused)), case["case_id"]))

    # ── la foto de la piscina ────────────────────────────────────────────────
    def _juror_ok(self, row, now: int) -> bool:
        policy = self.policy
        if not (row["ai"] and row["participate"] and row["asn"] is not None and row["country"] and row["prefix_h"]):
            return False
        if row["att_state"] == "invalid":    # rc12: firmó como suya una prueba falsa (o la de otro nodo): mintió
            return False
        if now - row["first_seen"] < policy.juror_age or now - row["net_since"] < policy.juror_age \
                or now - row["last_seen"] > policy.seen_within or row["suspended_until"] > now:
            return False
        days = self.store.one("SELECT COUNT(*) FROM seen_days WHERE node = ? AND day > ?", row["node"],
                              now // DAY - policy.seen_window)[0]
        return days >= policy.seen_days

    def _entry_ok(self, row) -> bool:
        """La entrada de este nodo en la foto, acotada: si no vale (campos fuera de rango, o no cabe en una página) el
        nodo se queda fuera de la foto con registro, y lo que se firma y lo que se publica siguen siendo lo mismo."""
        problem = pool_entry_problem(jury.pool_entry(dict(row)))
        if problem:
            self.log(f"node {str(row['node'])[:12]} left out of the pool ({problem})")
        return not problem

    def snapshot_pool(self) -> None:
        """La foto de la hora en curso (una por hora). Cuenta la de la hora ANTERIOR a la de cada informe, así que
        siempre está firmada antes de que el informe exista. Una hora sin autoridad no tiene foto."""
        now = int(self.clock())
        h, period = now // HOUR, now // self.policy.admit_every
        with self.store.tx():
            if self.store.one("SELECT 1 FROM pools WHERE h = ?", h):
                return
            eligible = [r for r in self.store.all("SELECT * FROM nodes") if self._juror_ok(r, now)]
            members = [r for r in eligible if r["admitted"] is not None]
            newcomers = sorted((r for r in eligible if r["admitted"] is None), key=lambda r: (r["first_seen"], r["node"]))
            admitted_now = self.store.one("SELECT COUNT(*) FROM nodes WHERE admitted = ?", period)[0]
            room = max(0, max(ADMIT_MIN, int(len(members) * ADMIT_SHARE)) - admitted_now)
            for r in newcomers[:room]:
                self.store.db.execute("UPDATE nodes SET admitted = ? WHERE node = ?", (period, r["node"]))
            # la admisión (quiénes son miembros y cuántas altas caben) no depende de lo que se publique: solo se deja
            # fuera de la foto la entrada que no vale, y el nodo conserva su plaza
            chosen = members + newcomers[:room]
            # rc12: verificado solo si su instancia no la presenta otro nodo (una instancia, un nodo); sin más peso
            shown = self._shown()
            checked = attest.unique({r["node"]: {"state": r["att_state"], "inst_h": r["att_inst"]} for r in chosen})
            entries = sorted((jury.pool_entry({**dict(r), "v": r["att_provider"]
                                               if checked[r["node"]]["state"] == "verified"
                                               and r["att_provider"] in shown else None})
                              for r in chosen if self._entry_ok(r)), key=lambda p: p["node"])
            last = self.store.one("SELECT root FROM pools ORDER BY h DESC LIMIT 1")
            self.store.db.execute("INSERT INTO pools(h, root, prev, size, asns, entries) VALUES(?,?,?,?,?,?)",
                                  (h, jury.pool_root(entries), last["root"] if last else "0" * 64, len(entries),
                                   len({e["asn"] for e in entries}), json.dumps(entries)))

    # ── el sorteo ────────────────────────────────────────────────────────────
    def beacon(self, round_: int) -> str | None:
        """La aleatoriedad de drand de esa ronda, si los dos operadores dan la misma firma y cuadra; si no, None."""
        answers = []
        for url in DRAND_URLS:
            try:
                data = json.loads(self.get(url.format(chain=jury.DRAND_CHAIN, round=round_)))
                signature, randomness = data["signature"], data["randomness"]
                if data["round"] != round_ or not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature) \
                        or randomness != jury.randomness_of(signature):
                    return None
                answers.append((signature, randomness))
            except (OSError, ValueError, KeyError, TypeError):
                return None
        return answers[0][1] if answers[0] == answers[1] else None

    def _why_not_draw(self, case, now: int) -> str | None:
        case_id, target, at = case["case_id"], case["target"], case["at"]
        if now >= jury.draw_time(at) + jury.CASE_TTL_S:
            return "expired"
        if target in self.never:
            return "never_block"
        window = [r for r in self.store.all("SELECT case_id, at, status, drawn_at FROM cases WHERE target = ?", target)
                  if jury.case_window(r["at"]) == jury.case_window(at)]
        if any(r["drawn_at"] for r in window if r["case_id"] != case_id) \
                or min((r["case_id"] for r in window if r["status"] == "waiting"), default=case_id) != case_id:
            return "duplicate_window"           # un caso por objetivo y ventana: gana el case_id más bajo
        drawn = self.store.one("SELECT COUNT(*) FROM cases WHERE target = ? AND drawn_at > ?", target, now - 30 * DAY)[0]
        if drawn >= jury.MAX_DRAWS_PER_TARGET_30D:
            return "target_cap"
        pool = self.store.one("SELECT size FROM pools WHERE h = ?", jury.pool_hour(at))
        if not pool:
            return "no_pool"
        if not pool["size"]:
            return "no_jury"
        today = self.store.one("SELECT COUNT(*) FROM cases WHERE drawn_at >= ?", now - now % DAY)[0]
        if today >= pool["size"] * DRAWS_PER_NODE // (jury.jury_size(pool["size"], self.net) * 2):
            return "quota"
        return None

    # ── 0.1.2 · el jurado de latidos (revisión 0.1.2, 06-idea C) ─────────────
    # Un caso «beacon» espera (hasta BEACON_WINDOW_S) a que BEACON_MIN_REPORTERS hosts de redes, países y prefijos
    # distintos informen del mismo latido (jury.beacon_compatible). Lo sortea el de case_id más bajo, con la ronda de
    # drand del informe que COMPLETÓ el quórum (nadie conoce el azar cuando se forma: quien manda el último informe no
    # puede elegir jurado), y los demás quedan unidos a él («merged») como su corroboración, que va en el panel.
    def _beacon_group(self, target: str) -> tuple | None:
        """(caso que se sortea, miembros) del primer quórum de ese objetivo, en orden de case_id: cada caso en espera,
        por turno, reúne los compatibles con él (jury.beacon_compatible), uno por prefijo de red. Hay quórum con
        BEACON_MIN_REPORTERS de sistemas autónomos distintos (en el
        laboratorio, nodos distintos). Así todo nodo honesto llega al mismo, y uno raro no bloquea a los demás."""
        rows = self.store.all("SELECT * FROM cases WHERE target = ? AND kind = 'beacon' AND status = 'waiting' "
                              "AND report IS NOT NULL ORDER BY case_id", target)
        for lead in rows:
            report = json.loads(lead["report"] or "{}")
            prefixes, members = set(), []
            for r in [lead] + [r for r in rows if r["case_id"] != lead["case_id"]]:
                if r is not lead and not jury.beacon_compatible(report, json.loads(r["report"] or "{}")):
                    continue
                who = json.loads(r["reporter"] or "{}")
                key = who.get("node") if self.net == "lab" else who.get("prefix_h")
                if key in (None, "") or key in prefixes:
                    continue   # dos informes desde el mismo prefijo cuentan como uno
                prefixes.add(key)
                members.append(r)
            asns = {json.loads(m["reporter"] or "{}").get("asn") for m in members}
            # ronda 3 (S2): sistemas autónomos distintos, siempre (cinco prefijos de un mismo proveedor no bastan)
            if (self.net == "lab" and len(members) >= jury.BEACON_MIN_REPORTERS) or \
                    len(asns - {None, ""}) >= jury.BEACON_MIN_REPORTERS:
                return lead, members
        return None

    def _beacon_due(self, row, now: int):
        """(el caso con su `at` efectivo, corroboración) si toca sortearlo ya; None si aún no (o se cerró)."""
        group = self._beacon_group(row["target"])
        if group is None or row["case_id"] not in {m["case_id"] for m in group[1]}:
            if now > row["at"] + jury.BEACON_WINDOW_S:
                with self.store.tx():
                    self._close(row["case_id"], "rejected", "no_quorum")
            return None
        lead, members = group
        if lead["case_id"] != row["case_id"]:
            return None   # lo sortea el caso que abre el quórum; este irá unido a él
        at = max(m["at"] for m in members)
        if now < jury.draw_time(at):
            return None
        case = dict(row)
        case["at"] = at
        return case, [{"case_id": m["case_id"], "report_hash": m["report_hash"]} for m in members
                      if m["case_id"] != row["case_id"]]

    def draw_due(self) -> None:
        for row in self.store.all("SELECT * FROM cases WHERE status = 'waiting' ORDER BY at, case_id"):
            now = int(self.clock())
            beacon = None
            if row["kind"] == "beacon":
                beacon = self._beacon_due(row, now)
                if beacon is None:
                    continue
            elif now < jury.draw_time(row["at"]):
                continue
            with self.store.tx():
                case = self.store.one("SELECT * FROM cases WHERE case_id = ? AND status = 'waiting'", row["case_id"])
                if case and beacon:
                    case = {**dict(case), "at": beacon[0]["at"]}
                why = case and self._why_not_draw(case, now)
                if why:
                    self._close(case["case_id"], "rejected", why)
            if not case or why:
                continue
            round_ = jury.drand_round(case["at"])
            randomness = self.beacon(round_)            # red: fuera de la transacción
            with self.store.tx():
                case = self.store.one("SELECT * FROM cases WHERE case_id = ? AND status = 'waiting'", row["case_id"])
                if not case:
                    continue
                if beacon:
                    case = {**dict(case), "at": beacon[0]["at"]}
                if randomness is None:                  # se congela y se reintenta; al cabo de una hora, se cierra
                    failed = case["drand_failed_at"] or now
                    self.store.db.execute("UPDATE cases SET drand_failed_at = ? WHERE case_id = ?",
                                          (failed, case["case_id"]))
                    self.log(f"case {case['case_id'][:12]}: drand round {round_} not agreed yet")
                    if now - failed >= DRAND_GIVE_UP_S:
                        self._close(case["case_id"], "rejected", "drand_mismatch")
                    continue
                why = self._why_not_draw(case, now)
                if why:
                    self._close(case["case_id"], "rejected", why)
                    continue
                self._draw(case, round_, randomness, now,
                           others=self._corroborators([m["case_id"] for m in beacon[1]]) if beacon else ())
                if beacon and self.store.one("SELECT 1 FROM cases WHERE case_id = ? AND status = 'drawn'",
                                             case["case_id"]):
                    self.store.db.execute("UPDATE cases SET corroboration = ? WHERE case_id = ?",
                                          (json.dumps(beacon[1]), case["case_id"]))
                    for m in beacon[1]:
                        self.store.db.execute("UPDATE cases SET status = 'merged', reason = ? WHERE case_id = ?",
                                              (case["case_id"], m["case_id"]))

    def _corroborators(self, ids) -> list:
        """Las redes (node, asn, country, prefix_h) de quienes corroboran un caso «beacon»: fuera del jurado (S2)."""
        out = []
        for cid in ids or ():
            row = self.store.one("SELECT reporter FROM cases WHERE case_id = ?", cid)
            if row and row["reporter"]:
                out.append(json.loads(row["reporter"]))
        return out

    def _draw(self, case, round_: int, randomness: str, now: int, others=()) -> None:
        pool = self.store.one("SELECT * FROM pools WHERE h = ?", jury.pool_hour(case["at"]))
        entries = json.loads(pool["entries"])
        n = jury.jury_size(len(entries), self.net)
        panel = jury.draw(case["case_id"], round_, randomness, entries, json.loads(case["reporter"]), n, net=self.net,
                          others=others)
        if panel is None:
            self._close(case["case_id"], "rejected", "no_jury")
            return
        self.store.db.execute(
            "UPDATE cases SET status = 'drawn', drawn_at = ?, round = ?, randomness = ?, pool_h = ?, pool_root = ?, "
            "pool_size = ?, pool_asns = ?, n = ?, panel = ?, recused = '[]', deadline = ? WHERE case_id = ?",
            (now, round_, randomness, pool["h"], pool["root"], len(entries), pool["asns"], n, json.dumps(panel),
             jury.draw_time(case["at"]) + jury.CASE_TTL_S, case["case_id"]))
        self.log(f"case {case['case_id'][:12]}: jury of {n} drawn from {len(entries)}")

    # ── el recuento ──────────────────────────────────────────────────────────
    def _votes(self, case_id: str) -> dict:
        return {r["juror"]: json.loads(r["body"]) for r in self.store.all("SELECT * FROM votes WHERE case_id = ?", case_id)}

    def _close(self, case_id: str, status: str, reason: str | None) -> None:
        self.store.db.execute("UPDATE cases SET status = ?, reason = ?, approved_at = ?, published_at = NULL, "
                              "feed_page = NULL, item = NULL WHERE case_id = ?",
                              (status, reason, int(self.clock()) if status == "approved" else None, case_id))
        self.log(f"case {case_id[:12]}: {status}{f' ({reason})' if reason else ''}")

    def _escalation_log(self, entry: dict) -> None:
        fd = os.open(os.path.join(self.store.directory, "escalated.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": int(self.clock()), **entry}, sort_keys=True) + "\n")

    def _obs_ok(self, case, votes: dict, strict: bool = True) -> set | None:
        """L3-3: los jurados de un caso «beacon» cuyo beacon_here abre una hoja del compromiso que publicaron en un
        latido llegado al relevo ANTES de que la autoridad viera el caso. None si el caso no es «beacon». `strict`
        (por omisión): además, solo de nodos atestados, con antigüedad y uno por ASN; sin él, sin esas condiciones
        (para mandar a revisión humana lo que solo pasaría sin ellas, decisión 9)."""
        if case["kind"] != "beacon":
            return None
        try:
            b = (json.loads(case["report"] or "{}") or {}).get("beacon") or {}
            port, ip = int(b.get("port") or 0), case["target"]
        except (ValueError, TypeError):
            return set()
        out = set()
        by_asn: dict = {}
        now = int(self.clock())
        for juror, v in sorted(votes.items()):
            ev = v.get("evidence") if isinstance(v, dict) else None
            obs = ev.get("obs") if isinstance(ev, dict) else None
            if "beacon_here" not in (v.get("signals") or []) or not isinstance(obs, dict):
                continue
            row = self.store.one("SELECT root, rx_at FROM obs WHERE node = ? AND at = ?", juror, obs.get("at"))
            if not (row and row["rx_at"] <= case["seen_at"] and jury.obs_opens(ev, ip, port, row["root"])):
                continue
            # revisión (Sybil): una observación propia solo cuenta de un nodo con identidad que cuesta: atestado (su
            # proveedor de nube lo firma), con antigüedad, y una por red (ASN): mil llaves en una red son una
            if not strict:
                out.add(juror)
                continue
            node = self.store.one("SELECT asn, first_seen, att_state FROM nodes WHERE node = ?", juror)
            if not node or node["att_state"] != "verified" or node["asn"] is None \
                    or now - int(node["first_seen"] or now) < self.policy.beacon_obs_age:
                continue
            if node["asn"] in by_asn:
                continue
            by_asn[node["asn"]] = juror
            out.add(juror)
        return out

    @staticmethod
    def _period(case) -> int | None:
        """El periodo del informe de un caso «beacon» (para comprobar las estadísticas de los `beacon_here`)."""
        try:
            return int(((json.loads(case["report"] or "{}") or {}).get("beacon") or {}).get("period") or 0) or None
        except (ValueError, TypeError, KeyError, IndexError):
            return None

    def close_due(self) -> None:
        for row in self.store.all("SELECT case_id FROM cases WHERE status = 'drawn' ORDER BY case_id"):
            with self.store.tx():
                case = self.store.one("SELECT * FROM cases WHERE case_id = ? AND status = 'drawn'", row["case_id"])
                if not case:
                    continue
                panel = json.loads(case["panel"])
                keys = [p["node"] for p in panel]
                votes = {k: v for k, v in self._votes(case["case_id"]).items() if k in keys}
                if int(self.clock()) < case["deadline"] and len(votes) < len(keys):
                    continue
                result = jury.tally(keys, votes, case["n"], self.net, case["kind"], self._period(case),
                                    obs_ok=self._obs_ok(case, votes))
                veto_networks = {p["asn"] for p in panel if p["node"] in result["vetoes"]}
                if len(veto_networks) >= 2:
                    self._close(case["case_id"], "rejected", "veto")
                    self._strike(case["node"], case["case_id"], "report")
                    continue
                if result["vetoes"]:
                    why = "veto"
                elif not result["approved"]:
                    if not self._unverified_beacon_for_review(case, keys, votes):
                        self._close(case["case_id"], "rejected", "confirmations")
                        continue
                    why = "beacon_unverified"
                elif case["pool_size"] < jury.BOOTSTRAP_MIN_POOL or case["pool_asns"] < jury.BOOTSTRAP_MIN_ASNS:
                    why = "bootstrap"
                else:
                    self._close(case["case_id"], "approved", None)
                    continue
                self._close(case["case_id"], "escalated", why)
                self._escalation_log({"why": why, **self.evidence(case["case_id"])})

    def _unverified_beacon_for_review(self, case, keys: list, votes: dict) -> bool:
        """Decisión 9 (aprobada por Mauricio): las condiciones duras de un beacon_here (nodo atestado, ≥ 30 días, uno
        por ASN) se mantienen; mientras la red sea pequeña (por debajo de los mínimos del arranque, como «bootstrap»),
        un caso «beacon» que SOLO pasaría contando los beacon_here que no las cumplen va a revisión humana (escalated,
        «beacon_unverified») en vez de rechazarse. Nunca se publica solo; la persona decide."""
        if case["kind"] != "beacon":
            return False
        if not (case["pool_size"] < jury.BOOTSTRAP_MIN_POOL or case["pool_asns"] < jury.BOOTSTRAP_MIN_ASNS):
            return False
        relaxed = jury.tally(keys, votes, case["n"], self.net, case["kind"], self._period(case),
                             obs_ok=self._obs_ok(case, votes, strict=False))
        return bool(relaxed["approved"]) and not relaxed["vetoes"]

    @staticmethod
    def _review_relaxed(case) -> bool:
        """¿Ese caso fue a revisión por «beacon_unverified»? (su aprobación y su ítem cuentan los beacon_here sin las
        condiciones duras: lo firmó la autoridad tras la revisión humana)."""
        return str(case["reason"] or "").endswith("beacon_unverified")

    # ── revisión humana y reputación ─────────────────────────────────────────
    def evidence(self, case_id: str) -> dict:
        """Lo que necesita quien revisa un caso: el informe firmado y lo que dijo cada jurado, en números."""
        case = self.store.one("SELECT * FROM cases WHERE case_id = ?", case_id)
        report = json.loads(case["report"] or "{}")
        keys = [p["node"] for p in json.loads(case["panel"] or "[]")]
        votes = [v for k, v in self._votes(case_id).items() if k in keys]
        return {"case_id": case_id, "target": case["target"], "kind": case["kind"], "reporter": case["node"],
                "tactics": report.get("tactics"), "timeline": report.get("timeline"),
                "samples": report.get("samples"), "verdicts": dict(collections.Counter(v["verdict"] for v in votes)),
                "jurors": len(keys), "need": jury.need(case["n"], self.net) if case["n"] else None,
                "signals": dict(collections.Counter(x for v in votes for x in v["signals"])),
                "pool_size": case["pool_size"], "pool_asns": case["pool_asns"]}

    def _strike(self, node: str, case_id: str, why: str) -> None:
        """Un castigo. Solo lo que contradice una revisión humana o un veto: nunca votar contra la mayoría ni decir
        «insuficiente». Dos del mismo tipo en 30 días, 30 días fuera."""
        now = int(self.clock())
        self.store.db.execute("INSERT OR IGNORE INTO penalties(node, case_id, why, at) VALUES(?,?,?,?)",
                              (node, case_id, why, now))
        count = self.store.one("SELECT COUNT(*) FROM penalties WHERE node = ? AND why = ? AND at > ?", node, why,
                               now - SUSPEND_WINDOW)[0]
        if count >= SUSPEND_AFTER:
            self.store.db.execute("UPDATE nodes SET suspended_until = MAX(suspended_until, ?) WHERE node = ?",
                                  (now + SUSPEND_FOR, node))
            self.log(f"node {node[:12]} suspended for 30 days ({count} {why} strikes)")

    def _vetoes(self, case_id: str, jurors: list[str]) -> list[dict]:
        """Los votos de veto de esos jurados, tal como los firmaron, en el orden de sus resúmenes."""
        rows = self.store.all("SELECT juror, sealed FROM votes WHERE case_id = ?", case_id)
        return sorted((json.loads(r["sealed"]) for r in rows if r["juror"] in jurors), key=overrule.digest)

    def reviewer(self) -> tuple[dict, str] | None:
        """La delegación vigente de la llave de quien revisa (tal como la firmó la maestra) y esa llave, o None. La ruta
        la dice `run --reviewer-delegation`; `approve`, que es otro proceso, la lee del estado."""
        path = self.reviewer_path or self.store.meta("reviewer_path")
        if not path:
            return None
        try:
            with open(path, encoding="utf-8") as f:
                outer = json.load(f)
        except (OSError, ValueError) as e:
            self.log(f"reviewer delegation unreadable ({type(e).__name__})")
            return None
        master = self.master if self.secret else self.store.meta("master") or self.master
        rev = self.revocations() if self.revocations_path else None
        revoked = (consensus.unseal(rev, master) or {}).get("reviewer_revoked") if rev else None
        key = overrule.delegated(outer, master, self.net, int(self.clock()), revoked)
        if key is None:
            self.log("reviewer delegation not in force: renew it (tools/vaccines/renew-delegation.sh)")
            return None
        return outer, key

    def review(self, case_id: str) -> dict:
        """Un caso con vetos, para quien lo revisa: lo que dijo cada jurado y sus vetos firmados. No cambia nada."""
        case = self.store.one("SELECT * FROM cases WHERE case_id = ?", case_id)
        if not case or case["status"] not in ("escalated", "approved"):
            raise ValueError("no escalated or published case with that id")
        keys = [p["node"] for p in json.loads(case["panel"])]
        against = [k for k, v in self._votes(case_id).items() if k in keys and v["verdict"] == "veto"]
        if not against:
            raise ValueError("that case has no vetoes: approve it directly")
        return {"ctx": overrule.CASE_CTX, "net": self.net, "case_id": case_id, "why": case["reason"], "panel": keys,
                "evidence": self.evidence(case_id), "vetoes": self._vetoes(case_id, against)}

    def approve(self, case_id: str, signed: dict | None = None) -> None:
        """La revisión humana aprueba un caso escalado. Si tiene vetos, con la firma de quien revisa sobre esos mismos
        vetos (`signed`): viaja con lo publicado. Un veto descartado por la revisión cuesta un castigo. Uno ya publicado con
        vetos se vuelve a firmar igual (otra llave de revisión): cambia la firma y nada más."""
        who = self.reviewer() if signed is not None else None
        with self.store.tx():
            case = self.store.one("SELECT * FROM cases WHERE case_id = ?", case_id)
            if not case or case["status"] not in ("escalated", "approved"):
                raise ValueError("no escalated or published case with that id")
            again = case["status"] == "approved"
            keys = [p["node"] for p in json.loads(case["panel"])]
            votes = {k: v for k, v in self._votes(case_id).items() if k in keys}
            result = jury.tally(keys, votes, case["n"], self.net, case["kind"], self._period(case),
                                obs_ok=self._obs_ok(case, votes, strict=not self._review_relaxed(case)))
            if result["confirms"] < result["need"]:
                raise ValueError(f"only {result['confirms']} of {result['need']} confirmations: every Arx would reject it")
            if result["vetoes"]:
                if signed is None:
                    raise ValueError(f"{len(result['vetoes'])} veto(es): authority.py review {case_id} --file CASE, sign it "
                                     "on the reviewer's machine (feed.py review CASE -o SIGNED), and then approve it "
                                     "again with --review SIGNED")
                if who is None:
                    raise ValueError("no reviewer delegation in force (run --reviewer-delegation)")
                if (why := overrule.problem(signed, who[1], self.net, case_id,
                                            self._vetoes(case_id, result["vetoes"]))):
                    raise ValueError(f"the review does not match this case: {why}")
                self.store.db.execute("INSERT OR REPLACE INTO overruled(case_id, sealed, at) VALUES(?, ?, ?)",
                                      (case_id, json.dumps(signed, sort_keys=True), int(self.clock())))
            elif again:
                raise ValueError("that case is already published and has no vetoes to sign")
            if again:
                self._escalation_log({"case_id": case_id, "decision": "sign again"})
                return
            self._close(case_id, "approved", f"review: {case['reason']}")
            for juror in result["vetoes"]:
                self._strike(juror, case_id, "vote")
            self._escalation_log({"case_id": case_id, "decision": "approve"})

    def reject(self, case_id: str, reason: str) -> None:
        """La revisión humana rechaza (o retira, si ya estaba publicado). Castiga a quien confirmó y a quien informó."""
        with self.store.tx():
            case = self.store.one("SELECT * FROM cases WHERE case_id = ?", case_id)
            if not case or case["status"] not in ("escalated", "approved"):
                raise ValueError("no escalated or published case with that id")
            self._close(case_id, "rejected", f"review: {reason}")
            for juror, body in self._votes(case_id).items():
                if body["verdict"] == "confirm":
                    self._strike(juror, case_id, "vote")
            self._strike(case["node"], case_id, "report")
            self._escalation_log({"case_id": case_id, "decision": "reject", "reason": reason})

    # ── la publicación ───────────────────────────────────────────────────────
    def delegation(self) -> dict | None:
        """La delegación de la maestra para ESTA llave, vigente; si no, None (y entonces no se publica nada)."""
        try:
            with open(self.delegation_path, encoding="utf-8") as f:
                outer = json.load(f)
        except (OSError, ValueError) as e:
            self.log(f"delegation unreadable ({type(e).__name__}): nothing published")
            return None
        d = consensus.unseal(outer, self.master)
        start = consensus._parse(d.get("not_before")) if d else None
        end = consensus._parse(d.get("not_after")) if d else None
        now = datetime.fromtimestamp(int(self.clock()), timezone.utc)
        if not d or d.get("kind") != "network-delegation" or d.get("network_key") != self.pub \
                or d.get("net") != self.net:
            problem = "is not a delegation of the master key for this key and net"
        elif not start or not end or end - start > MAX_DELEGATION or not start <= now <= end:
            problem = "is not in force"
        else:
            if end - now < DELEGATION_WARN:
                self.log(f"delegation expires on {end:%Y-%m-%d}: renew it")
            return outer
        self.log(f"delegation {problem}: nothing published")
        return None

    def _sealed(self, name: str, body: dict) -> dict:
        """El sobre firmado de `name`. El serial (y `issued`) solo cambian cuando cambia el contenido."""
        digest = hashlib.sha256(jury.canonical(body)).hexdigest()
        now = int(self.clock())
        with self.store.tx():
            last = self.store.meta(f"signed:{name}") or {}
            if last.get("digest") == digest:
                return last["sealed"]
            # a lo menos el reloj: perder el estado no deja el canal clavado en un serial que los nodos ya pasaron
            serial = max(int(last.get("serial", 0)) + 1, now)
            sealed = consensus.seal({**body, "serial": serial, "issued": _iso(now)}, self.secret)
            self.store.set_meta(f"signed:{name}", {"digest": digest, "serial": serial, "sealed": sealed})
            return sealed

    def _write(self, name: str, data: bytes) -> None:
        """Escritura atómica y legible por quien la sirve; si no cambió nada, no se toca."""
        if not os.path.isdir(self.out):
            os.makedirs(self.out, exist_ok=True)
            os.chmod(self.out, 0o755)                     # el umask es 077: quien publica tiene que poder entrar
        path = os.path.join(self.out, name)
        with contextlib.suppress(OSError), open(path, "rb") as f:
            if f.read() == data:
                return
        tmp = f"{path}.{os.getpid()}.part"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            with os.fdopen(fd, "wb") as f:
                os.fchmod(f.fileno(), 0o644)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    def _upload(self, path: str, ctx: str, name: str, data: bytes, **more) -> dict:
        """Un documento en crudo: en la primera línea, el sobre firmado con su resumen; detrás, sus bytes."""
        head = consensus.seal({"ctx": ctx, "net": self.net, "path": path, "at": int(self.clock()), "node": self.pub,
                               "name": name, "sha256": hashlib.sha256(data).hexdigest(), **more}, self.secret)
        head["node"] = self.pub
        answer = json.loads(self.post(self.worker + path, json.dumps(head).encode() + b"\n" + data))
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            raise ValueError("the relay did not accept it")
        return answer

    def _prepare(self, name: str, parts: list[tuple[dict, dict]]) -> None:
        """Antes de publicar un índice, el relevo comprueba sus casos por trozos, uno en cada petición, y recuerda lo
        comprobado: publicarlo es entonces cotejar resúmenes. `parts`: los trozos, cada uno con el resumen de sus casos.
        Lo que no quepa en este ciclo o no conteste se repite en el siguiente."""
        kept = {c: d for c, d in (self.store.meta(f"relay:kept:{name}") or {}).items()
                if any(digests.get(c) == d for _, digests in parts)}
        calls = 0
        try:
            for part, digests in parts:
                if digests and all(kept.get(c) == d for c, d in digests.items()):
                    continue
                for _ in range(PREPARE_AGAIN):
                    if calls >= PREPARE_CALLS:
                        return
                    calls += 1
                    said = self._upload(PREPARE_PATH, "arx-prepare-v1", name, self._json(part)).get("relay")
                    if not isinstance(said, dict) or said.get("ok") is not True:
                        return                      # el porqué lo dice al publicar
                    kept.update((c, digests[c]) for c in said.get("kept") or () if c in digests)
                    if not said.get("pending"):
                        break
        except (OSError, ValueError) as e:
            self.log(f"prepare {name} failed: {type(e).__name__}: {e}")
            if isinstance(e, urllib.error.HTTPError):
                e.close()
        finally:
            with self.store.tx():
                self.store.set_meta(f"relay:kept:{name}", kept)

    def _parts(self, delegation: dict, name: str, body: dict, field: str, cases: list[dict],
               signed: dict | None = None) -> list[tuple[dict, dict]]:
        """Los trozos de un índice (`body` sin sus casos), de PREPARE_CASES en PREPARE_CASES."""
        out = []
        by, extra = (signed or {}).get("cases") or {}, (signed or {}).get("delegation")
        for i in range(0, len(cases), PREPARE_CASES):
            some = cases[i:i + PREPARE_CASES]
            mine = {c["case_id"]: by[c["case_id"]] for c in some if c["case_id"] in by}
            part = {**body, field: some, **({"overruled": {"delegation": extra, "cases": mine}} if mine else {})}
            out.append(({"delegation": delegation, publiclog.part_of(name): consensus.seal(part, self.secret)},
                        {c["case_id"]: hashlib.sha256(_canonical([c, mine.get(c["case_id"])])).hexdigest() for c in some}))
        return out

    def _send(self, name: str, data: bytes, parts) -> dict:
        """Al relevo, en crudo si ya se sabe que lo entiende (lo dijo al firmar un índice); si no, dentro del sobre."""
        index, canary = publiclog.part_of(name) is not None, name.startswith("canary-")
        if self.store.meta("relay:raw") and not canary:
            if index:
                self._prepare(name, parts() if parts else [])
            try:
                return self._upload(PUT_PATH, "arx-put-v1", name, data,
                                    **({"signed": True} if index and self._two_signatures() else {}))
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
                e.close()                                       # un relevo anterior: por la ruta de siempre
                with self.store.tx():
                    self.store.db.execute("DELETE FROM meta WHERE k = 'relay:raw'")
        base, path = (self.canary_worker, CANARY_PUBLISH_PATH) if canary else (self.worker, PUBLISH_PATH)
        request = consensus.seal({"ctx": "arx-publish-v1", "net": self.net, "path": path, "at": int(self.clock()),
                                  "node": self.pub, "name": name, "body": data.decode("ascii"),
                                  "sha256": hashlib.sha256(data).hexdigest(),
                                  **({"signed": True} if index and self._two_signatures() else {})}, self.secret)
        request["node"] = self.pub
        answer = json.loads(self.post(base + path, json.dumps(request).encode()))
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            raise ValueError("the relay did not accept it")
        if index and isinstance(answer.get("relay"), dict):
            with self.store.tx():
                self.store.set_meta("relay:raw", 1)
        return answer

    def _relay(self, name: str, data: bytes, parts=None) -> bool:
        """Sube un fichero al relevo si cambió (o toca refrescarlo). True si el relevo ya lo tiene; False si no pudo
        (se dice, y el ciclo siguiente lo repite). Las páginas de los ecos, al relevo del eco y por su ruta (W2); su
        índice, al de la red (X3: los hosts lo bajan de ahí y en él leen la dirección del relevo del eco).

        Cuando los Arx piden las dos firmas (0.1.3), un índice se sube con `signed`: el relevo lo guarda solo si pone la
        suya; si no, conserva el anterior y contesta 503."""
        canary = bool(re.fullmatch(r"canary-[1-9][0-9]*\.json", name))
        if not (self.relay_publish and (self.canary_worker if canary else self.worker)):
            return True
        digest, now = hashlib.sha256(data).hexdigest(), int(self.clock())
        last = self.store.meta(f"relay:{name}") or {}
        if last.get("sha256") == digest and 0 <= now - last.get("at", 0) < PUBLISH_REFRESH_S:
            return True
        self.public_log.published(name, data)
        try:
            answer = self._send(name, data, parts)
        except (OSError, ValueError) as e:
            self.log(f"publish {name} failed: {type(e).__name__}: {e}{self._second(e)}")
            return False
        # lo guardó, pero su firma aún no lo sostiene
        if not self.public_log.answered(name, answer.get("relay"), self._two_signatures()):
            with self.store.tx():
                self.store.db.execute("DELETE FROM meta WHERE k = ?", (f"relay:kept:{name}",))
            return False
        with self.store.tx():
            self.store.set_meta(f"relay:{name}", {"sha256": digest, "at": now})
        return True

    @staticmethod
    def _second(e: Exception) -> str:
        """Por qué el relevo no puso su firma, si esa fue la respuesta."""
        if not isinstance(e, urllib.error.HTTPError):
            return ""
        with contextlib.closing(e):
            try:
                said = json.loads(e.read(4096)) if e.code == 503 else None
            except (OSError, ValueError):
                return ""
        if not isinstance(said, dict) or said.get("error") != "second signature":
            return ""
        relay = said.get("relay")
        why = str(relay.get("why") or "?")[:80] if isinstance(relay, dict) else "RELAY_SIGN_KEY or its delegation"
        return f" (no second signature: {why}; the relay keeps serving the previous one)"

    def panels(self) -> list[dict]:
        out = []
        for c in self.store.all("SELECT * FROM cases WHERE status = 'drawn' ORDER BY case_id"):
            out.append({"case_id": c["case_id"], "report_hash": c["report_hash"],
                        "target": {"type": "ip", "value": c["target"]}, "kind": c["kind"], "round": c["round"],
                        "randomness": c["randomness"], "pool_root": c["pool_root"], "pool_size": c["pool_size"],
                        "n": c["n"], "need": jury.need(c["n"], self.net), "deadline": c["deadline"],
                        **({"corroboration": json.loads(c["corroboration"])} if c["corroboration"] else {}),
                        "panel": [{"node": p["node"], "x25519": p["x25519"],
                                   **({"v": p["v"]} if p.get("v") in jury.VERIFIED else {})}
                                  for p in json.loads(c["panel"])]})
        return out

    def items(self) -> list[dict]:
        """Lo que se publica, entero y sin sus páginas."""
        return sorted((i for page in self.feed_pages() for i in page), key=lambda i: i["case_id"])

    def _item(self, c) -> dict | None:
        """Lo que se publica de un caso aprobado, sin su caducidad. Se decide una vez, con los datos de su aprobación; None
        si los nodos no lo aceptarían."""
        if c["item"]:
            return json.loads(c["item"])
        drawn = json.loads(c["panel"])
        keys = [p["node"] for p in drawn]
        verified = sorted(p["node"] for p in drawn if p.get("v") in jury.VERIFIED)
        votes = {r["juror"]: r for r in self.store.all("SELECT * FROM votes WHERE case_id = ?", c["case_id"])}
        obs_ok = self._obs_ok(c, {k: json.loads(r["body"]) for k, r in votes.items()}, strict=not self._review_relaxed(c))
        item = {"ctx": "arx-network-item-v1", "net": self.net, "case_id": c["case_id"],
                "target": {"type": "ip", "value": c["target"]}, "kind": c["kind"],
                "reporter": {"node": c["node"], "report_hash": c["report_hash"]},
                "draw": {"chain": jury.DRAND_CHAIN, "round": c["round"], "randomness": c["randomness"],
                         "pool_root": c["pool_root"], "pool_size": c["pool_size"], "n": c["n"],
                         "need": jury.need(c["n"], self.net),
                         # rc12: qué jurados eran nodos verificados (solo si alguno: lo de antes no cambia)
                         **({"verified": verified} if verified else {}),
                         # L3-3: en un «beacon», qué beacon_here estaban comprometidos antes del caso (cada Arx
                         # que recibe el ítem solo cuenta esos)
                         **({"obs_ok": sorted(obs_ok)} if obs_ok is not None else {})},
                "panel": keys,
                # un veto descartado por la revisión humana no viaja: quien lo dio cuenta como «no confirmó»
                "votes": [json.loads(votes[k]["sealed"]) for k in keys
                          if k in votes and votes[k]["verdict"] != "veto"]}
        now = int(self.clock())
        ip, why = jury.verify_item({**item, "expires": now + _item_ttl(c["kind"])}, self.net, now, consensus.unseal)
        if not ip:  # nunca se publica lo que los propios nodos rechazarían
            self.log(f"case {c['case_id'][:12]} not published: {why}")
            return None
        with self.store.tx():
            self.store.db.execute("UPDATE cases SET item = ? WHERE case_id = ?",
                                  (json.dumps(item, sort_keys=True), c["case_id"]))
        return item

    def _feed_rows(self, never=()) -> tuple[list, list]:
        """Los casos aprobados que cuentan hoy (salvo los de `never`): los publicados que no han caducado y los que
        esperan sitio, en su orden."""
        now = int(self.clock())
        rows = [c for c in self.store.all("SELECT * FROM cases WHERE status = 'approved' AND "
                                          "COALESCE(published_at, approved_at) > ?", now - FEED_WAIT_S)
                if c["target"] not in never
                and (c["published_at"] is None or c["published_at"] + _item_ttl(c["kind"]) > now)]
        # los que ya tienen página, primero: conservan la suya. Los demás (de antes de las páginas), del más reciente al
        # más antiguo, como se publicaban
        return (sorted((c for c in rows if c["published_at"] is not None),
                       key=lambda c: ((0, c["published_at"]) if c["feed_page"] is not None else (1, -c["published_at"]),
                                      c["case_id"])),
                sorted((c for c in rows if c["published_at"] is None),
                       key=lambda c: (URGENCY.get(c["kind"], len(URGENCY)), c["approved_at"], c["case_id"])))

    def feed_pages(self) -> list[list[dict]]:
        """Lo que se publica, repartido en páginas. Un resultado publicado sigue en su página hasta que caduca, y su
        caducidad cuenta desde que se publicó; uno nuevo entra en la primera con sitio, los más urgentes antes, y la
        primera página les guarda una parte (FIRST_PAGE). La primera página existe siempre."""
        now, limit = int(self.clock()), MAX_FEED_BYTES * 3 // 4  # dentro del sobre va en base64
        room = [[limit, MAX_ITEMS] for _ in range(FEED_PAGES)]
        pages: list[list[dict]] = [[] for _ in range(FEED_PAGES)]
        published, waiting = self._feed_rows(self.never)
        placed = []
        for c in published + waiting:
            item = self._item(c)
            if item is None:
                continue
            since = c["published_at"] if c["published_at"] is not None else now
            item["expires"] = since + _item_ttl(c["kind"])
            size = len(_canonical(item)) + OVERRULE_ROOM
            if size > limit:
                self.log(f"case {c['case_id'][:12]} not published: {size} bytes")
                continue
            own = [c["feed_page"]] if c["feed_page"] is not None and c["feed_page"] <= FEED_PAGES else []
            kept = (0, 0) if c["kind"] in FIRST_PAGE or own == [1] else (limit // 4, MAX_ITEMS // 4)
            k = next((k for k in (*own, *range(1, FEED_PAGES + 1))
                      if room[k - 1][0] - size >= (kept[0] if k == 1 else 0)
                      and room[k - 1][1] > (kept[1] if k == 1 else 0)), None)
            if k is None:
                self.log(f"feed full: {len(waiting)} result(s) waiting for a place")
                break
            room[k - 1][0] -= size
            room[k - 1][1] -= 1
            pages[k - 1].append(item)
            if (since, k) != (c["published_at"], c["feed_page"]):
                placed.append((since, k, c["case_id"]))
        with self.store.tx():
            self.store.db.executemany("UPDATE cases SET published_at = ?, feed_page = ? WHERE case_id = ? "
                                      "AND status = 'approved'", placed)
            self.store.db.execute("UPDATE cases SET item = NULL WHERE item IS NOT NULL AND "
                                  "COALESCE(published_at, approved_at) <= ?", (now - FEED_WAIT_S,))
        while len(pages) > 1 and not pages[-1]:
            pages.pop()
        return [sorted(page, key=lambda i: i["case_id"]) for page in pages]

    def _publish_feed(self, delegation: dict) -> None:
        """Las páginas del feed, cada una con sus dos firmas. La primera (`network.json`) lleva además el serial de las
        otras, si las hay, y va la última y siempre: cada Arx baja solo las páginas que cambiaron, y una que no subió se
        repite en el ciclo siguiente."""
        docs, serials = [], []
        for k, items in reversed(list(enumerate(self.feed_pages(), 1))):
            signed = self._overruled(items)
            kind = {"ctx": "arx-network-feed-v1", "net": self.net,
                    **({"kind": "network-feed"} if k == 1 else {"kind": "network-feed-page", "page": k})}
            feed = self._sealed("feed" if k == 1 else f"feed-{k}", {
                **kind, "items": items, **({"overruled": signed} if signed else {}),
                **({"pages": serials[::-1]} if k == 1 and serials else {})})
            serials.append(self.store.meta(f"signed:feed-{k}")["serial"] if k > 1 else 0)
            rev = self.revocations() if k == 1 else None
            docs.append((relaylog.feed_name(k), {"delegation": delegation, "feed": feed,
                                                 **({"revocations": rev} if rev else {})}, kind, items, signed))
        failed = 0
        for name, doc, kind, items, signed in docs:
            data = self._json(doc)
            self._write(name, data)
            if name != "network.json" and failed >= FEED_FAILS:  # un relevo caído: el resto, al ciclo siguiente
                continue
            failed += not self._relay(name, data, lambda n=name, k=kind, i=items, s=signed: self._parts(
                delegation, n, k, "items", i, s))
        self._drop_pages("feed", len(docs))

    def _overruled(self, items: list[dict]) -> dict:
        """Lo que firmó quien revisó los casos con vetos que se publican, con su delegación; vacío si no hay ninguno."""
        rows = {r["case_id"]: json.loads(r["sealed"]) for r in self.store.all("SELECT case_id, sealed FROM overruled")}
        cases = {i["case_id"]: rows[i["case_id"]] for i in items if i["case_id"] in rows}
        who = self.reviewer() if cases else None
        return {"delegation": who[0], "cases": cases} if who else {}

    def publish(self) -> None:
        """Lo publicado, por familias y en este orden: el feed (sus páginas y, después, la primera); las páginas de los
        paneles y, solo si subieron todas, su índice; las de la piscina y, solo si subieron todas, su índice. Si una
        familia falla se dice y se repite en el ciclo siguiente, sin detener a las demás.

        Si un índice no llega a subir, el relevo se queda con páginas nuevas bajo el índice viejo: cada página se
        comprueba contra el hash que firma el índice, así que un cliente que lo baje en ese hueco ve que no cuadra,
        la trata como «no disponible este ciclo» y reintenta en el siguiente. Es un hueco de disponibilidad: nunca
        mezcla páginas de una versión con el índice de otra."""
        delegation = self.delegation()
        if delegation is None:
            return
        if self.store.meta("out") != self.out:                  # para que `pool` sepa qué auditar sin que se lo digan
            with self.store.tx():
                self.store.set_meta("out", self.out)
        for key, value in (("reviewer_path", os.path.abspath(self.reviewer_path) if self.reviewer_path else ""),
                           ("master", self.master)):            # para `approve`, que es otro proceso
            if self.store.meta(key) != value:
                with self.store.tx():
                    self.store.set_meta(key, value)
        self._publish_feed(delegation)
        if self.canary_zone:   # 0.1.2 · canarios: el canal de los ecos, su propia familia
            self.publish_canary(delegation)
        sealed, pages, held = self._panels()
        if held:
            self.log(f"panels overflow: {held} case(s) held")
        self._family("panels", {PANELS_PAGE.format(b + 1): raw for b, raw in enumerate(pages)}, "network-panels.json",
                     {"delegation": delegation, "panels": sealed},
                     lambda: self._parts(delegation, "network-panels.json",
                                         {"ctx": "arx-panels-v1", "kind": "network-panels", "net": self.net}, "entries",
                                         [p for raw in pages for p in json.loads(raw)["panels"]]))
        pool = self.store.one("SELECT * FROM pools ORDER BY h DESC LIMIT 1")
        if pool:
            try:
                raws = pool_pages(json.loads(pool["entries"]), self.net, pool["h"])
            except ValueError as e:                             # mejor sin foto que una foto a medias
                self.log(f"pool not published: {e}")
                return
            sealed = self._sealed("pool", {"ctx": "arx-pool-v1", "kind": "network-pool", "net": self.net, "h": pool["h"],
                                           "pool_root": pool["root"], "prev": pool["prev"], "size": pool["size"],
                                           "asns": pool["asns"], "pages": [hashlib.sha256(r).hexdigest() for r in raws]})
            self._family("pool", {POOL_PAGE.format(k): raw for k, raw in enumerate(raws, 1)}, "network-pool.json",
                         index := {"delegation": delegation, "pool": sealed}, lambda: [(index, {})])

    def revocations(self) -> dict | None:
        """La lista de revocaciones firmada por la maestra (02-H6), si hay una y la firma vale; si no, nada (el
        paquete sale igual: cada host guarda lo que ya retiró)."""
        if not self.revocations_path:
            return None
        try:
            with open(self.revocations_path, encoding="utf-8") as f:
                sealed = json.load(f)
        except (OSError, ValueError) as e:
            self.log(f"revocations unreadable ({type(e).__name__}): published without them")
            return None
        body = consensus.unseal(sealed, self.master)
        if not body or body.get("kind") != "revocations":
            self.log("revocations not signed by the master key: published without them")
            return None
        return sealed

    @staticmethod
    def _json(obj: dict) -> bytes:
        return json.dumps(obj, sort_keys=True).encode()

    def _panels(self) -> tuple[dict, list[bytes], int]:
        """El índice firmado de los paneles, sus páginas y cuántos casos quedaron retenidos. Las páginas llevan el serial
        del índice, así que el serial se decide antes: no cambia mientras no cambien los casos, y entonces ni un byte."""
        panels = self.panels()
        extra = self._attest_extra()
        digest = hashlib.sha256(jury.canonical({"net": self.net, "panels": panels, "attest_x25519": self.attest_pub,
                                                **extra})).hexdigest()
        last = self.store.meta("signed:panels") or {}
        if last.get("digest") == digest:
            buckets, pages, held = panel_pages(panels, self.net, int(last["serial"]))
            signed = consensus.unseal(last["sealed"], self.pub) or {}
            if signed.get("buckets") == buckets and signed.get("pages") == [hashlib.sha256(r).hexdigest() for r in pages]:
                return last["sealed"], pages, held
        now = int(self.clock())
        with self.store.tx():
            last = self.store.meta("signed:panels") or {}
            # a lo menos el reloj: perder el estado no deja el canal clavado en un serial que los nodos ya pasaron
            serial = max(int(last.get("serial", 0)) + 1, now)
            buckets, pages, held = panel_pages(panels, self.net, serial)
            sealed = consensus.seal({"ctx": "arx-panels-v1", "kind": "network-panels", "net": self.net, "serial": serial,
                                     "issued": _iso(now), "buckets": buckets, "attest_x25519": self.attest_pub,
                                     **extra, "pages": [hashlib.sha256(r).hexdigest() for r in pages]}, self.secret)
            self.store.set_meta("signed:panels", {"digest": digest, "serial": serial, "sealed": sealed})
        return sealed, pages, held

    def _family(self, family: str, pages: dict[str, bytes], index_name: str, index: dict, parts=None) -> None:
        """Escribe las páginas y el índice y sube al relevo primero las páginas y, solo si todas están arriba, el índice:
        el relevo nunca sirve un índice cuyas páginas no tiene. Tras un fallo, el resto de la familia espera al ciclo
        siguiente (sin esperar 256 veces a un relevo caído); lo que ya subió no se vuelve a subir."""
        index_data = self._json(index)
        for name, data in pages.items():
            self._write(name, data)
        self._write(index_name, index_data)
        self._drop_pages(family, len(pages))
        if all(self._relay(name, data) for name, data in pages.items()):
            self._relay(index_name, index_data, parts)

    def _drop_pages(self, family: str, last: int) -> None:
        """Las páginas que sobran de un reparto mayor."""
        for name in os.listdir(self.out):
            found = _PAGE_FILE.fullmatch(name)
            if found and (found.group(1) or found.group(2) or "feed") == family and int(found.group(3)) > last:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.out, name))

    # ── limpieza ─────────────────────────────────────────────────────────────
    def purge(self) -> None:
        now = int(self.clock())
        with self.store.tx():
            db = self.store.db
            old = "SELECT case_id FROM cases WHERE status = 'rejected' AND seen_at < ?"
            db.execute(f"DELETE FROM votes WHERE case_id IN ({old})", (now - PURGE_TARGET_S,))  # noqa: S608
            db.execute("UPDATE cases SET target = NULL, reporter = NULL, panel = NULL, report = NULL "
                       "WHERE status = 'rejected' AND seen_at < ?", (now - PURGE_TARGET_S,))
            db.execute("DELETE FROM votes WHERE case_id IN (SELECT case_id FROM cases WHERE seen_at < ?)",
                       (now - KEEP_S,))
            db.execute("DELETE FROM cases WHERE seen_at < ? AND status IN ('rejected', 'approved')", (now - KEEP_S,))
            db.execute("DELETE FROM penalties WHERE at < ?", (now - 2 * SUSPEND_WINDOW,))
            db.execute("DELETE FROM overruled WHERE case_id NOT IN (SELECT case_id FROM cases WHERE status = 'approved')")
            db.execute("DELETE FROM obs WHERE rx_at < ?", (now - OBS_KEEP_S,))
            db.execute("DELETE FROM ek_challenges WHERE created < ?", (now - EK_KEEP_S,))
            db.execute("DELETE FROM seen_days WHERE day < ?", (now // DAY - 2 * self.policy.seen_window,))
            db.execute("DELETE FROM nodes WHERE last_seen < ?", (now - KEEP_S,))
            db.execute("DELETE FROM pools WHERE h < ? AND h NOT IN (SELECT pool_h FROM cases WHERE status = 'drawn' "
                       "AND pool_h IS NOT NULL)", ((now - KEEP_S) // HOUR,))
            db.execute("DELETE FROM canary_echoes2 WHERE seen_at < ?", (now - CANARY_KEEP_S,))
            db.execute("DELETE FROM canary_drops WHERE seen_at < ?", (now - CANARY_KEEP_S,))
            db.execute("DELETE FROM canary_tickets WHERE at < ?", (now - 14 * DAY,))
            self.public_log.purge(db, now)

    # ── 0.1.2 · canarios con eco externo ─────────────────────────────────────
    def _ticket_key(self) -> dict:
        if getattr(self, "_tkey", None) is None:
            self._tkey = load_or_create_ticket_key(os.path.join(self.store.directory, TICKET_KEY_FILE))
        return self._tkey

    def _sign_tickets(self, node: str, blinded: list, now: int) -> None:
        """R1: firma a ciegas (RFC 9474) lo que un nodo con latido pide en él, hasta CANARY_TICKETS_WEEK por semana. La
        autoridad no ve el mensaje: luego, al dar de alta un canario, nadie sabe qué nodo lo pidió."""
        from arx import blindsig
        # como quien informa: un nodo recién nacido no pide tickets (un enjambre de llaves nuevas no los multiplica)
        row = self.store.one("SELECT first_seen FROM nodes WHERE node = ?", node)
        if not row or now - row["first_seen"] < self.policy.reporter_age:
            return
        week = now - 7 * DAY
        done = self.store.one("SELECT COUNT(*) AS n FROM canary_tickets WHERE node = ? AND at > ?", node, week)["n"]
        key = self._ticket_key()
        for b in blinded:
            if done >= CANARY_TICKETS_WEEK:
                return
            try:
                raw = base64.b64decode(b, validate=True)
                sig = blindsig.blind_sign(key, raw)
            except (ValueError, TypeError):
                self.log("canary ticket: blinded message ignored (shape)")
                continue
            h = hashlib.sha256(raw).hexdigest()
            if self.store.db.execute("INSERT OR IGNORE INTO canary_tickets(node, h, sig, at) VALUES(?,?,?,?)",
                                     (node, h, base64.b64encode(sig).decode(), now)).rowcount:
                done += 1

    def post_tickets(self) -> int:
        """Las firmas ciegas pendientes, al relevo (cada nodo recoge las suyas con una petición firmada)."""
        rows = self.store.all("SELECT node, h, sig FROM canary_tickets WHERE sent = 0 LIMIT 200")
        if not rows:
            return 0
        request = consensus.seal({"ctx": "arx-canary-tickets-v1", "net": self.net, "at": int(self.clock()),
                                  "node": self.pub, "items": [{"node": r["node"], "h": r["h"], "sig": r["sig"]}
                                                              for r in rows]}, self.secret)
        request["node"] = self.pub
        answer = json.loads(self.post(self.canary_worker + CANARY_TICKETS_PATH, json.dumps(request).encode()))
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            raise ValueError("canary tickets: unexpected answer")
        with self.store.tx():
            for r in rows:
                self.store.db.execute("UPDATE canary_tickets SET sent = 1 WHERE node = ? AND h = ?", (r["node"], r["h"]))
        return len(rows)

    def ticket_jwk(self) -> dict:
        from arx import blindsig
        return blindsig.jwk(blindsig.public(self._ticket_key()))

    def pull_canary(self) -> int:
        """Los ecos sellados del relevo, por cursor. La autoridad no puede abrir ninguno (van sellados para la caja de
        cada canario): solo comprueba su forma, los guarda una semana y los firma en el índice."""
        cursor, added, drops_after = int(self.store.meta("canary_cursor") or 0), 0, None
        for _page in range(MAX_PAGES):
            now = int(self.clock())
            request = consensus.seal({"ctx": "arx-req-v1", "net": self.net, "path": CANARY_EXPORT_PATH, "at": now,
                                      "node": self.pub, "cursor": cursor, "limit": PAGE,
                                      **({"drops_after": drops_after} if drops_after else {})}, self.secret)
            request["node"] = self.pub
            try:
                data = json.loads(self.post(self.canary_worker + CANARY_EXPORT_PATH, json.dumps(request).encode()))
            except urllib.error.HTTPError as e:
                e.close()
                raise OSError(f"canary export answered {e.code}") from None
            if not isinstance(data, dict) or data.get("ok") is not True or not isinstance(data.get("echoes"), list) \
                    or not _int(data.get("cursor"), cursor, 2**62) or not isinstance(data.get("more"), bool):
                raise ValueError("canary export: unexpected answer")
            with self.store.tx():
                for row in data["echoes"]:
                    if not (isinstance(row, dict) and _hex64(row.get("pubid")) and isinstance(row.get("hid"), str)
                            and _HID.fullmatch(row["hid"]) and isinstance(row.get("sealed"), str)
                            and len(row["sealed"]) <= CANARY_SEALED_MAX and _B64.fullmatch(row["sealed"])
                            and _int(row.get("rx_at"), 1_600_000_000, 4_000_000_000)):
                        self.log("canary_echoes: row ignored (shape)")
                        continue
                    added += self.store.db.execute(
                        "INSERT OR IGNORE INTO canary_echoes2(pubid, hid, sealed, at, seen_at) VALUES(?,?,?,?,?)",
                        (row["pubid"], row["hid"], row["sealed"], row["rx_at"], now)).rowcount
                # H2: los descartes por canario: se publican para que el dueño sepa que hubo usos (B3: por páginas)
                for d in data.get("drops") or []:
                    if isinstance(d, dict) and _hex64(d.get("pubid")) \
                            and _int(d.get("day"), 0, 10**6) and _int(d.get("n"), 0, 2**40):
                        self.store.db.execute(
                            "INSERT INTO canary_drops(pubid, day, n, seen_at) VALUES(?,?,?,?) ON CONFLICT(pubid, day) "
                            "DO UPDATE SET n = MAX(n, excluded.n), seen_at = excluded.seen_at",
                            (d["pubid"], d["day"], d["n"], now))
                self.store.set_meta("canary_cursor", data["cursor"])
            advanced, cursor = data["cursor"] != cursor, data["cursor"]
            nxt = data.get("drops_after")
            drops_after = nxt if isinstance(nxt, str) and re.fullmatch(r"cdrop:[0-9]+:[0-9a-f]{64}", nxt) else None
            if (not data["more"] or not advanced) and not drops_after:
                break
        return added

    def poll_dns(self) -> int:
        """Opcional: las consultas DNS de las zonas del eco en la analítica de Cloudflare (dnsAnalyticsAdaptive, todos los
        planes, minutos de retraso), para el cebo cuyo cliente resuelve y conecta a un puerto sin proxy (Postgres). De
        cada nombre solo se saca el tid; los nombres no se guardan (el cursor lleva la hora y el sha256 de los nombres
        ya vistos en ese mismo segundo, para no atascarse ni repetir). Los tid van al relevo en LOTES firmados (H14)."""
        if not self.cf_dns or not self.canary_worker or not self.canary_zones:
            return 0
        from arx.modules import canaryecho
        now = int(self.clock())
        last = self.store.meta("canary_dns") or {}
        if now - int(last.get("polled") or 0) < CANARY_DNS_EVERY_S:
            return 0
        since = int(last["since"]) if _int(last.get("since"), 0, 2**40) else now - HOUR
        done_at = set(last.get("done_at") or []) if isinstance(last.get("done_at"), list) else set()
        items, recent, newest, newest_done = [], {}, since, set(done_at)
        for zone in self.canary_zones:
            query = ("query($zone: String!, $since: Time!, $suffix: String!) { viewer { zones(filter: {zoneTag: $zone}) "
                     "{ dnsAnalyticsAdaptive(limit: 1000, filter: {datetime_geq: $since, queryName_like: $suffix}, "
                     "orderBy: [datetime_ASC]) { datetime queryName queryType coloName } } } }")
            answer = json.loads(self.cf_post(CF_GRAPHQL, json.dumps({"query": query, "variables": {
                "zone": self.cf_dns["zone_tag"], "since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since)),
                "suffix": f"%.{zone}"}}).encode(), self.cf_dns["token"]))
            zones = (((answer or {}).get("data") or {}).get("viewer") or {}).get("zones") or []
            rows = (zones[0] or {}).get("dnsAnalyticsAdaptive") if zones and isinstance(zones[0], dict) else None
            if not isinstance(rows, list):
                raise ValueError("dns analytics: unexpected answer")
            for r in rows:
                raw = r.get("datetime") if isinstance(r, dict) else None
                when = consensus._parse(raw[:-1] + "+00:00" if isinstance(raw, str) and raw.endswith("Z") else raw)
                if when is None:
                    continue
                seen, name = int(when.timestamp()), str(r.get("queryName") or "")
                mark = hashlib.sha256(f"{seen}|{name}".encode()).hexdigest()[:16]
                if seen < since or (seen == since and mark in done_at):
                    continue
                if seen > newest:
                    newest, newest_done = seen, set()
                if seen == newest:
                    newest_done.add(mark)
                token = canaryecho.parse_label(name, zone)
                if token is None:
                    continue
                tid = canaryecho.tid_for(token)
                if seen - recent.get(tid, -10**12) < CANARY_DNS_GAP_S:
                    continue
                recent[tid] = seen
                qtype = r.get("queryType") if isinstance(r.get("queryType"), str) and re.fullmatch(
                    r"[A-Z0-9]{1,10}", r["queryType"]) else None
                colo = r.get("coloName") if isinstance(r.get("coloName"), str) and re.fullmatch(
                    r"[A-Z]{3,4}", r["coloName"]) else None
                items.append({"tid": tid, "seen": seen, **({"qtype": qtype} if qtype else {}),
                              **({"colo": colo} if colo else {})})
        sent = 0
        while items:
            batch = items[:CANARY_DNS_BATCH]
            request = consensus.seal({"ctx": "arx-canary-dns-v2", "net": self.net, "at": int(self.clock()),
                                      "node": self.pub, "items": batch}, self.secret)
            request["node"] = self.pub
            try:
                answer = json.loads(self.post(self.canary_worker + CANARY_DNS_PATH, json.dumps(request).encode()))
            except (OSError, ValueError) as e:
                self.log(f"canary dns echo failed: {type(e).__name__}")
                return sent   # el cursor no avanza: lo que faltaba se repite en el ciclo siguiente
            done = answer.get("done") if isinstance(answer, dict) else None
            if not _int(done, 1, len(batch)):
                self.log("canary dns echo: unexpected answer")
                return sent
            sent += int(answer.get("stored") or 0)
            items = items[done:]
        with self.store.tx():
            self.store.set_meta("canary_dns", {"polled": now, "since": newest, "done_at": sorted(newest_done)[:4096]})
        return sent

    def publish_canary(self, delegation: dict) -> None:
        """El índice firmado de los ecos (con las zonas y la dificultad de las altas: no van en el código de Arx) y sus
        páginas por cubo del pubid. Se refirma cada hora aunque nada cambie (H8: cada host sabe si el canal está vivo);
        las páginas no llevan serial (H9), así que una sin cambios conserva su sha256 y nadie la vuelve a bajar."""
        now = int(self.clock())
        entries = [{"pubid": r["pubid"], "hid": r["hid"], "at": r["at"], "sealed": r["sealed"]} for r in self.store.all(
            "SELECT pubid, hid, at, sealed FROM canary_echoes2 WHERE seen_at >= ? ORDER BY pubid, hid",
            now - CANARY_KEEP_S)]
        day = now // DAY
        drops = [{"pubid": r["pubid"], "day": r["day"], "n": r["n"]} for r in self.store.all(
            "SELECT pubid, day, n FROM canary_drops WHERE day >= ? AND pubid != '*' ORDER BY pubid, day", day - 7)]
        dropped = sum(r["n"] for r in self.store.all("SELECT n FROM canary_drops WHERE pubid != '*' AND day >= ?",
                                                     day - 1))
        buckets, pages, held = canary_pages(entries, self.net, drops)
        body = {"ctx": "arx-canary-feed-v2", "kind": "canary-feed", "net": self.net, "buckets": buckets,
                "zones": self.canary_zones, "pow_bits": self.canary_pow_bits, "dropped_24h": dropped,
                "ticket_jwk": self.ticket_jwk(),
                # X3: dónde dan de alta los hosts, bajan las páginas y recogen sus tickets (W2: quizá otra cuenta)
                **({"relay": self.canary_worker} if self.canary_worker else {}),
                "pages": [hashlib.sha256(r).hexdigest() for r in pages]}
        digest = hashlib.sha256(jury.canonical(body)).hexdigest()
        with self.store.tx():
            last = self.store.meta("signed:canary") or {}
            if last.get("digest") == digest and 0 <= now - int(last.get("at") or 0) < CANARY_RESIGN_S:
                sealed = last["sealed"]
            else:
                serial = max(int(last.get("serial", 0)) + 1, now)
                sealed = consensus.seal({**body, "serial": serial, "issued": _iso(now)}, self.secret)
                self.store.set_meta("signed:canary", {"digest": digest, "serial": serial, "sealed": sealed, "at": now})
        if held:
            self.log(f"canary echoes overflow: {held} left out (oldest first)")
        self._family("canary", {CANARY_PAGE.format(b + 1): raw for b, raw in enumerate(pages)}, CANARY_INDEX,
                     {"delegation": delegation, "canary": sealed})

    # ── para la persona ──────────────────────────────────────────────────────
    def reader(self, source: str):
        """Cómo leer lo publicado: un directorio, o la URL del relevo (`https://…/vaccines`)."""
        if source.startswith("https://"):
            return lambda name: self.get(f"{source.rstrip('/')}/{name}")

        def read(name: str) -> bytes:
            with open(os.path.join(source, name), "rb") as f:
                return f.read()
        return read

    def status(self) -> dict:
        pool = self.store.one("SELECT h, size, asns, root FROM pools ORDER BY h DESC LIMIT 1")
        counts = dict(self.store.all("SELECT status, COUNT(*) FROM cases GROUP BY status"))
        escalated = [{"why": r["reason"], **self.evidence(r["case_id"])}
                     for r in self.store.all("SELECT * FROM cases WHERE status = 'escalated' ORDER BY seen_at")]
        attested = {f"{r['att_state']}:{r['att_provider'] or '-'}": r["n"] for r in self.store.all(
            "SELECT att_state, att_provider, COUNT(*) AS n FROM nodes GROUP BY att_state, att_provider")}
        published, waiting = self._feed_rows(self.never)
        feed = {"published": len(published), "waiting": len(waiting),
                "oldest_waiting": min((c["approved_at"] for c in waiting), default=None)}
        return {"net": self.net, "last_cycle": self.store.meta("last_cycle"),
                "nodes": self.store.one("SELECT COUNT(*) FROM nodes")[0], "attest": attested,
                "versions": {r["version"]: r["n"] for r in self.store.all(
                    "SELECT version, COUNT(*) AS n FROM nodes WHERE last_seen > ? GROUP BY version ORDER BY version",
                    int(self.clock()) - 7 * DAY)},
                "pool": dict(pool) if pool else None, "cases": counts, "feed": feed, "escalated": escalated,
                "public_log": self.public_log.status(), "relay_copy": self.copies.status()}


ATTEST_KEY_FILE = "attest.key"
ATTEST_MAX_B64 = 24 * 1024
JWKS_EVERY_S = 6 * HOUR
# 0.1.3 (B68). El reto de un TPM: se publica 12 h (los nodos leen el índice cada hora), se repite a la semana si nadie lo
# contestó, se renueva al mes y su secreto vale 45 días
EK_OPEN_S, EK_RETRY_S, EK_RENEW_S, EK_KEEP_S, EK_OPEN_MAX = 12 * HOUR, 7 * DAY, 30 * DAY, 45 * DAY, 32
TRUST_URLS = 4             # direcciones distintas por ciclo
ORACLE_WINDOW_S = 290      # Oracle admite cinco minutos entre la fecha de la petición y su reloj
ORACLE_ROOTS_S = 30 * DAY  # y cambia sus raíces: se vuelven a pedir


def _http_date(text: str) -> int:
    return calendar.timegm(time.strptime(text, "%a, %d %b %Y %H:%M:%S GMT"))


def _root_list(raw: bytes, at: int) -> list[str]:
    """Las raíces de la respuesta de Oracle ({"certificates": [DER en base64]}): solo autoridades firmadas por sí mismas."""
    said = json.loads(raw)["certificates"]
    certs = x509min.load(attest_x509.unb64(c, 8000) for c in said[:32] if isinstance(c, str))
    return [attest_x509.b64(c.der) for c in certs if c.ca is not None and c.valid_at(at) and c.signed_by(c)]


def load_or_create_ticket_key(path: str) -> dict:
    """R1: la llave RSA de los tickets ciegos (RFC 9474), 2048 bits, solo de su dueño. La primera vez se crea. Su pública
    (JWK) va en canary.json y en el Worker (CANARY_TICKET_JWK): `authority.py canary-ticket-key --state DIR`."""
    from arx import blindsig
    if not os.path.exists(path):
        key = blindsig.generate(2048)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            json.dump({k: hex(v) for k, v in key.items()}, f)
    if os.stat(path).st_mode & 0o077:
        raise ValueError(f"{path}: the key must be readable only by its owner (chmod 600)")
    with open(path, encoding="ascii") as f:
        d = json.load(f)
    return {k: int(d[k], 16) for k in ("n", "e", "d", "p", "q")}


def load_or_create_attest_key(path: str) -> bytes:
    """La llave X25519 de la prueba de instancia (64 hex, solo su dueño). La primera vez se crea. Nunca se imprime."""
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(os.urandom(32).hex() + "\n")
    return load_key(path)


def load_key(path: str) -> bytes:
    """La semilla de la llave «red» (64 hex), de un fichero que solo su dueño puede leer. Nunca se imprime."""
    mode = os.stat(path).st_mode
    if mode & 0o077:
        raise ValueError(f"{path}: the key must be readable only by its owner (chmod 600)")
    with open(path, encoding="ascii") as f:
        raw = f.read().strip()
    if not _HEX64.fullmatch(raw):
        raise ValueError(f"{path}: not a key")
    return bytes.fromhex(raw)


def load_secret_text(path: str) -> str:
    """Un secreto de texto (el token de la analítica), de un fichero que solo su dueño puede leer. Nunca se imprime."""
    if os.stat(path).st_mode & 0o077:
        raise ValueError(f"{path}: the token must be readable only by its owner (chmod 600)")
    with open(path, encoding="ascii") as f:
        raw = f.read().strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-]{20,200}", raw):
        raise ValueError(f"{path}: not a token")
    return raw


def main(argv: list[str] | None = None, **deps) -> int:
    p = argparse.ArgumentParser(prog="authority.py", description="Arx network authority")
    sub = p.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="one cycle every 10 minutes (or --once)")
    run.add_argument("--worker", required=True, help="base URL of the relay")
    run.add_argument("--key", required=True, help="the network key file (0600)")
    run.add_argument("--delegation", required=True, help="the delegation signed by the master key")
    run.add_argument("--out", required=True, help="where the signed files are published")
    run.add_argument("--net", required=True, choices=list(jury.NETS))
    run.add_argument("--once", action="store_true")
    run.add_argument("--publish", action=argparse.BooleanOptionalAction, default=True,
                     help="also upload the signed files to the relay (default: yes)")
    run.add_argument("--master", default=MASTER_PUBKEY, help="master public key (lab only)")
    run.add_argument("--never-block", default=NEVER_BLOCK_FILE)
    run.add_argument("--revocations", default="", help="the master's signed revocations file, carried in network.json")
    run.add_argument("--reviewer-delegation", default="",
                     help="0.1.3: the master's delegation of the reviewer key (needed to approve a case with vetoes)")
    run.add_argument("--canary-zone", action="append", default=[],
                     help="0.1.2: a canary echo zone (repeatable); publishes canary.json (none: off)")
    run.add_argument("--canary-worker", default="", help="0.1.2: the canary echo relay (its own Worker; default: --worker)")
    run.add_argument("--canary-pow-bits", type=int, default=CANARY_POW_BITS,
                     help="0.1.2: proof of work for a new canary registration (0-28; the Worker's CANARY_POW_BITS)")
    run.add_argument("--cf-dns-token", default="", help="0.1.2: a file (0600) with a Cloudflare API token that can only "
                                                        "read the echo zone's analytics (optional DNS echoes)")
    run.add_argument("--cf-zone-tag", default="", help="0.1.2: the echo zone's id, for the DNS echoes")
    for name in ("status", "pool", "review", "approve", "reject", "rewind", "canary-ticket-key", "forget-log"):
        s = sub.add_parser(name)
        if name in ("review", "approve", "reject"):
            s.add_argument("case_id")
        if name == "review":
            s.add_argument("--file", required=True, help="where the case goes, to be signed with feed.py review")
        if name == "approve":
            s.add_argument("--review", help="what the reviewer signed (needed if the case has vetoes)")
        if name == "reject":
            s.add_argument("--reason", required=True)
        if name == "pool":
            s.add_argument("--source", help="audit what a directory or a relay URL (https://…/vaccines) serves "
                                            "(default: the directory this state last published to)")
            s.add_argument("--master", default=MASTER_PUBKEY, help="master public key (lab only)")
    restore = sub.add_parser("restore", help="0.1.3: put a copy of the relay back into its new database")
    restore.add_argument("--worker", required=True, help="base URL of the relay")
    restore.add_argument("--key", required=True, help="the network key file (0600)")
    restore.add_argument("--net", required=True, choices=list(jury.NETS))
    restore.add_argument("--copy", default="", help="a file name in <state>/copies (default: the newest)")
    restore.add_argument("--order", help="what feed.py restore-order signed (a copy of the previous key, or an older one)")
    for s in sub.choices.values():
        s.add_argument("--state", required=True)
    a = p.parse_args(argv)
    previous = os.umask(0o077)           # el estado y la llave, privados; y quien nos llame conserva el suyo
    try:
        return _dispatch(a, deps)
    finally:
        os.umask(previous)


def _dispatch(a: argparse.Namespace, deps: dict) -> int:
    if a.cmd == "run":
        if a.net == "prod" and a.master != MASTER_PUBKEY:
            raise SystemExit("--master is for the lab: production uses the master key that every Arx carries")
        cf_dns = None
        if a.cf_dns_token or a.cf_zone_tag:
            if not (a.cf_dns_token and a.cf_zone_tag and a.canary_zone):
                raise SystemExit("--cf-dns-token and --cf-zone-tag go together, and need --canary-zone")
            cf_dns = {"token": load_secret_text(a.cf_dns_token), "zone_tag": a.cf_zone_tag}
        authority = Authority(a.state, a.net, worker=a.worker, secret=load_key(a.key), delegation=a.delegation,
                              out=a.out, master=a.master, never_block=a.never_block, relay_publish=a.publish,
                              revocations=a.revocations, reviewer=a.reviewer_delegation,
                              canary_zone=a.canary_zone, cf_dns=cf_dns,
                              canary_pow_bits=a.canary_pow_bits, canary_worker=a.canary_worker, **deps)
        with contextlib.closing(authority):
            return _serve(authority, a.once)
    if not os.path.exists(os.path.join(a.state, "authority.db")):
        raise SystemExit(f"no authority state in {a.state}")
    if a.cmd == "restore":
        deps = {**deps, "net": a.net, "worker": a.worker, "secret": load_key(a.key)}
    authority = Authority(a.state, **deps)
    with contextlib.closing(authority):
        return _command(authority, a)


def _serve(authority: Authority, once: bool) -> int:
    """Un ciclo cada 10 minutos. Un ciclo roto no para la autoridad: se dice y se reintenta en el siguiente."""
    while True:
        started = time.monotonic()
        try:
            authority.cycle()
        except Exception as e:  # noqa: BLE001
            authority.log(f"cycle failed: {type(e).__name__}: {e}")
            if once:
                return 1
        if once:
            return 0
        time.sleep(max(1.0, CYCLE_S - (time.monotonic() - started)))


def _read_json(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _command(authority: Authority, a: argparse.Namespace) -> int:
    if a.cmd == "status":
        print(json.dumps(authority.status(), indent=1, sort_keys=True))
    elif a.cmd == "pool":
        pool = authority.store.one("SELECT * FROM pools ORDER BY h DESC LIMIT 1")
        if not pool:
            print("no pool snapshot yet")
        else:
            entries = json.loads(pool["entries"])
            summary = {"h": pool["h"], "root": pool["root"], "prev": pool["prev"], "size": pool["size"],
                       "asns": pool["asns"], "countries": len({e["country"] for e in entries})}
            source = a.source or authority.store.meta("out")
            try:                            # lo publicado, auditado como lo haría cualquiera: todas las páginas
                if not source:
                    raise ValueError("not audited: no --source, and this state has not published anything yet")
                summary["audit"] = audit_pool(authority.reader(source), a.master, authority.clock(), authority.net)
            except ValueError as e:
                summary["audit"] = {"ok": False, "error": str(e)}
            print(json.dumps(summary, indent=1))
            return 0 if summary["audit"]["ok"] else 1
    elif a.cmd == "canary-ticket-key":                     # R1: la pública de los tickets, para CANARY_TICKET_JWK
        print(json.dumps(authority.ticket_jwk(), separators=(",", ":")))
    elif a.cmd == "rewind":                                # si se reconstruye el relevo: volver a tirar de todo
        with authority.store.tx():
            authority.store.db.execute("DELETE FROM meta WHERE k = 'cursor'")
        print("cursor rewound: the next cycle pulls the relay from the beginning (nothing is counted twice)")
    elif a.cmd == "forget-log":                            # tras rehacer la base del relevo con otra llave de firma
        authority.public_log.forget()
        print("public log forgotten: the next cycle reads the relay's log from its first entry")
    elif a.cmd == "restore":
        try:
            done = authority.copies.restore(a.copy, _read_json(a.order) if a.order else None)
        except (OSError, ValueError) as e:
            raise SystemExit(str(e)) from None
        print(f"restore: {done['name']} is back in the relay ({done['rows'].get('nodes', 0)} nodes)")
    else:
        try:
            if a.cmd == "review":
                with open(a.file, "w", encoding="utf-8") as f:
                    json.dump(authority.review(a.case_id), f, sort_keys=True)
                print(f"review: {a.case_id} written to {a.file}: sign it with feed.py review")
                return 0
            if a.cmd == "approve":
                authority.approve(a.case_id, _read_json(a.review) if a.review else None)
            else:
                authority.reject(a.case_id, a.reason)
        except (OSError, ValueError) as e:
            raise SystemExit(str(e)) from None
        print(f"{a.cmd}: {a.case_id} (published in the next cycle)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
