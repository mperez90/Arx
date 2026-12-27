#!/usr/bin/env python3
"""Arx · el lado que PRODUCE las vacunas (D2, red de Arx). Lo usa ASL, nunca un host defendido.

Cada Arx ya sabe recibir: paquete firmado con Ed25519, serial creciente (repetir uno antiguo no deshace una
retirada), validación local que no ejecuta nada y despliegue escalonado (`arx vaccines`). Esto es lo que faltaba:

  keygen      la llave maestra (privada, 0600, para guardarla offline; o --keychain: directa al Llavero de macOS, sin
              mostrarla) y su pública para ASL_PUBKEY
  delegate    la maestra autoriza una llave del NAS (señuelos, o la autoridad de la red: --kind network), por ≤ 30 días
  renew       las dos delegaciones a la vez, con UNA lectura de la maestra (renew-delegation.sh)
  decoy-keygen / decoy-feed   en el NAS: su llave, y de los indicadores del señuelo al paquete firmado del canal
  network-keygen              en el NAS: la llave de la autoridad de la red (tools/network/authority.py)
  relay-keygen                la llave con que el relevo cofirma lo que publica la autoridad (secreto del Worker,
              RELAY_SIGN_KEY); la maestra la delega aparte (`delegate --kind relay`, `renew --relay-pub`)
  network-keys                el alta de una vez: la llave del relevo (fichero 0600) y la de quien revisa los casos con
              vetos (Llavero de este Mac), con las líneas de renew.conf. Repetirla enseña las que ya hay
  review      enseña un caso con vetos (`authority.py review`) y, si quien revisa dice que sí, lo firma con su llave
  candidates  de los indicadores de un señuelo (`arx forensics --indicators`) a vacunas candidatas: IPs públicas
              de atacantes confirmados y hashes de lo que quedó en cuarentena, con caducidad corta
  build       valida cada vacuna con la MISMA función que usará cada host (`vaccines.validate`, sin muestras del
              host), sube el serial respecto al paquete anterior (verificado con la pública) y firma
  verify      abre un paquete con la pública y resume lo que lleva
  revocations la lista ENTERA de lo retirado (llaves del NAS de señuelos o de la red, ids de vacuna), firmada por la
              maestra y con serial creciente (0.1.2, 02-H6). El NAS la mete tal cual en cada paquete delegado
              (`decoy-feed --revocations`, `authority.py run --revocations`): llega a los hosts en 15-30 min, no en 24 h

La llave privada llega por la entrada estándar (de un llavero o de una tarjeta), nunca por argumento ni fichero
temporal. Lo que no valida no se firma: el productor se equivoca antes que los hosts.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

from arx import consensus, ed25519, jury  # noqa: E402

MAX_TTL_DAYS = 30
DEFAULT_TTL_DAYS = 7
DECOY_TTL_HOURS = 48           # el canal de los señuelos: los hosts no aceptan más de 72 h
DECOY_REISSUE_HOURS = 12       # sin nada nuevo, el mismo paquete se renueva cada 12 h (no cada pocos minutos)
MAX_DELEGATION_DAYS = 30
RELAY_NOT_TAKEN = 3            # `renew`: todo firmado y escrito, y el relevo no aceptó su delegación
KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT = "arx-vaccines", "master"
REVIEWER_SERVICE, REVIEWER_ACCOUNT = "arx-network-review", "reviewer"      # quien revisa los casos con vetos (0.1.3)
DELEGATIONS = ("decoy", "network", "relay", "reviewer")
_KEY_FIELDS = ("decoy_revoked", "network_revoked", "relay_revoked", "reviewer_revoked")
_SOURCE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def keygen(out_dir: str, name: str = "asl-vaccines.key") -> str:
    secret = os.urandom(32)
    path = os.path.join(out_dir, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # nunca pisa una llave que ya existe
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex() + "\n")
    return ed25519.public_key(secret).hex()


def _in_keychain(service: str, account: str) -> bool:
    return subprocess.run(["security", "find-generic-password", "-s", service, "-a", account],
                          capture_output=True).returncode == 0


def keygen_keychain(service: str = KEYCHAIN_SERVICE, account: str = KEYCHAIN_ACCOUNT,
                    label: str = "Arx · llave maestra de vacunas",
                    note: str = "Firma las vacunas de Arx. Copia fuera del Mac.") -> str:
    """macOS: una llave (la maestra, si no se dice otra) directa al Llavero, sin mostrarla ni escribirla en disco y sin
    ninguna app autorizada: cada uso pide permiso. Nunca pisa una que ya exista. Devuelve la pública."""
    if sys.platform != "darwin":
        raise SystemExit("--keychain is for macOS")
    if _in_keychain(service, account):
        raise SystemExit(f"there is already a key {service}/{account} in the keychain: nothing changed")
    secret = os.urandom(32)
    subprocess.run(["security", "add-generic-password", "-s", service, "-a", account,
                    "-l", label, "-j", note,
                    "-T", "", "-w", secret.hex()], check=True, capture_output=True)
    return ed25519.public_key(secret).hex()


def keychain_secret(service: str = KEYCHAIN_SERVICE, account: str = KEYCHAIN_ACCOUNT) -> bytes:
    r = subprocess.run(["security", "find-generic-password", "-s", service, "-a", account, "-w"],
                       capture_output=True, text=True)
    raw = r.stdout.strip()
    if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{64}", raw):
        raise SystemExit(f"the key {service}/{account} could not be read from the keychain (denied, or not there)")
    return bytes.fromhex(raw)


def network_keys(out_dir: str) -> dict:
    """El alta de las dos llaves de la segunda firma, en una orden: la del relevo a un fichero 0600 (se carga como
    secreto del Worker) y la de quien revisa al Llavero. La que ya exista se queda como está. Devuelve las públicas."""
    path = os.path.join(out_dir, "arx-relay.key")
    if os.path.exists(path):
        with open(path, encoding="ascii") as f:
            relay = ed25519.public_key(bytes.fromhex(f.read().strip())).hex()
    else:
        relay = None
    if sys.platform == "darwin" and _in_keychain(REVIEWER_SERVICE, REVIEWER_ACCOUNT):
        reviewer = ed25519.public_key(keychain_secret(REVIEWER_SERVICE, REVIEWER_ACCOUNT)).hex()
    else:
        reviewer = keygen_keychain(REVIEWER_SERVICE, REVIEWER_ACCOUNT, "Arx · llave de revisión de la red",
                                   "Firma los casos con vetos que revisa una persona. La delega la maestra.")
    return {"relay": relay or keygen(out_dir, "arx-relay.key"), "reviewer": reviewer, "relay_file": path}


def _plain(value, limit: int = 600) -> str:
    """Lo que escribió otro equipo, para leerlo en un terminal: una línea, sin caracteres de control."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=True)
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[:limit] + "…"


def show_case(case: dict, vetoes: list[dict]) -> str:
    """El caso para quien lo revisa: qué se propone, qué dijo el jurado y cada veto tal como lo firmó su jurado."""
    ev = case.get("evidence") if isinstance(case.get("evidence"), dict) else {}
    lines = [f"case {case['case_id']} ({case['net']})"]
    lines += [f"  {k}: {_plain(ev[k])}" for k in ("kind", "target", "reporter", "tactics", "timeline", "samples",
                                                  "verdicts", "need", "signals") if ev.get(k) is not None]
    lines.append(f"  why a person: {_plain(case.get('why') or '')}")
    lines.append(f"{len(vetoes)} veto(es) of {len(case['panel'])} jurors:")
    for v in vetoes:
        lines.append(f"  · {v['juror'][:16]}… target {_plain(v.get('target'))}")
        lines += [f"      {k}: {_plain(v[k])}" for k in ("signals", "sandbox", "llm", "evidence") if v.get(k)]
    return "\n".join(lines)


def delegate(master: bytes, pub: str, days: int, serial: int, now: datetime | None = None, kind: str = "decoy",
             net: str = "prod", revoked: set | None = None, relay_from: str | None = None) -> dict:
    """La maestra autoriza una llave del NAS, por ≤ 30 días: la de los señuelos o la de la autoridad de la red (que
    además dice de qué red: una delegación de laboratorio no vale en la real) o, aparte, la del relevo que cofirma y
    la de quien revisa los casos con vetos.
    Con `relay_from`, la de la red dice desde cuándo hace falta esa segunda firma. Nunca una llave retirada
    (`revoked`: la lista vigente y el historial, `revoked_keys`)."""
    if not re.fullmatch(r"[0-9a-f]{64}", pub) or not 1 <= days <= MAX_DELEGATION_DAYS or serial < 1 \
            or kind not in DELEGATIONS or net not in jury.NETS:
        raise ValueError("delegation")
    if pub in (revoked or ()):
        raise ValueError(f"the key {pub[:16]}… was revoked: it is never delegated again (generate a new NAS key)")
    now = now or _now()
    body = {"serial": serial, "not_before": _iso(now), "not_after": _iso(now + timedelta(days=days))}
    if kind == "decoy":
        body.update(kind="decoy-delegation", decoy_key=pub)
    elif kind == "relay":
        body.update(kind="relay-delegation", ctx="arx-delegation-v1", net=net, relay_key=pub)
    elif kind == "reviewer":
        body.update(kind="reviewer-delegation", ctx="arx-delegation-v1", net=net, reviewer_key=pub)
    else:
        body.update(kind="network-delegation", ctx="arx-delegation-v1", net=net, network_key=pub)
        if relay_from:
            body["relay_from"] = relay_since(relay_from)
    return consensus.seal(body, master)


def relay_since(*values) -> str:
    """La fecha más temprana desde la que se exige la firma del relevo. ValueError si alguna no es una fecha."""
    dates = [_parse_iso(v) for v in values if v]
    if not dates or None in dates:
        raise ValueError("relay-from must be an ISO date, e.g. 2027-01-20T00:00:00+00:00")
    return _iso(min(dates))


def decoy_digest(payload: dict, delegation: dict) -> str:
    """Lo que hace distinto a un paquete de los señuelos: sus vacunas (id e indicadores) y la delegación que lo avala.
    La fecha de emisión y la versión no cuentan: cambian en cada vuelta sin que cambie nada de lo que se protege."""
    import hashlib
    body = {"vaccines": sorted(({"id": v.get("id"), "iocs": v.get("iocs")} for v in payload.get("vaccines") or []),
                               key=lambda x: str(x["id"])),
            "delegation": delegation.get("sig") if isinstance(delegation, dict) else None}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _parse_iso(value) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _retired_ids(revoked: dict) -> set:
    """Los ids que retira una lista de revocaciones, para OMITIR del paquete. Se lee sin comprobar la firma: omitir es
    lo seguro (y el fichero es el del propio NAS); cada host la comprueba con la maestra antes de aplicar nada."""
    import base64
    try:
        body = json.loads(base64.b64decode(revoked["payload"]))
    except (KeyError, TypeError, ValueError):
        return set()
    if not isinstance(body, dict) or body.get("kind") != "revocations" or not isinstance(body.get("revoked"), list):
        return set()
    return {x for x in body["revoked"] if isinstance(x, str)}


def decoy_feed(indicators: list[dict], source: str, secret: bytes, delegation: dict, serial: int,
               ttl_hours: int = DECOY_TTL_HOURS, now: datetime | None = None, revoked: dict | None = None) -> dict:
    """Lo que publica el NAS cada pocos minutos: la delegación (de la maestra), el paquete (de su llave) y, si la hay,
    la lista de revocaciones de la maestra tal cual (02-H6: viaja con la cadencia de este canal)."""
    from arx.modules import vaccines as vac
    now = now or _now()
    from arx.modules.vaccines import DECOY_MAX_IPS
    vs = candidates(indicators, source, now=now, ttl_hours=min(int(ttl_hours), 72), max_ips=DECOY_MAX_IPS)
    if revoked:   # 02-H6: lo que la maestra retiró no se vuelve a publicar (los hosts lo ignorarían igualmente)
        vs = [v for v in vs if v.get("id") not in _retired_ids(revoked)]
    for v in vs:
        problem = vac._decoy_problem(v)
        status, why = vac.validate(v, samples=[])
        if problem or status != "valid":
            raise ValueError(f"{v.get('id')}: {problem or why}")
    from arx.modules.vaccines import DECOY_MAX_PER_PACKAGE
    if len(vs) > DECOY_MAX_PER_PACKAGE:
        raise ValueError(f"more than {DECOY_MAX_PER_PACKAGE} vaccines in one decoy package: hosts read only those")
    feed = {"kind": "decoy-feed", "serial": int(serial), "issued": _iso(now), "vaccines": vs}
    return {"delegation": delegation, "feed": consensus.seal(feed, secret), **({"revocations": revoked} if revoked
                                                                                 else {})}


# primero lo que más vale: lo de una intrusión confirmada y su C2; después, la fuerza bruta y los escaneos (cientos al día)
PRIORITY = ("c2_contact", "intrusion", "reverse_shell", "intel_ip", "auth_bruteforce", "port_scan")


def candidates(indicators: list[dict], source: str, ttl_days: int = DEFAULT_TTL_DAYS,
               now: datetime | None = None, ttl_hours: int | None = None, max_ips: int | None = None) -> list[dict]:
    """Una vacuna por señuelo y día con lo que su Arx confirmó. Solo IPs globales únicas (/32, /128) y sha256."""
    from arx.modules import attack
    if not _SOURCE.match(source):
        raise ValueError("source")
    now = now or _now()
    ttl = timedelta(hours=max(1, int(ttl_hours))) if ttl_hours else timedelta(days=max(1, min(int(ttl_days),
                                                                                           MAX_TTL_DAYS)))
    ips, hashes, kinds = set(), set(), set()
    ranked: list[str] = []
    for ind in indicators:
        if not isinstance(ind, dict) or ind.get("arx_indicators") != 1:
            raise ValueError("indicators")
        by_kind = ind.get("ips_by_kind") if isinstance(ind.get("ips_by_kind"), dict) else {}
        for kind in PRIORITY + tuple(k for k in by_kind if k not in PRIORITY):
            for raw in by_kind.get(kind) or []:
                if str(raw) not in ranked:
                    ranked.append(str(raw))
        for raw in ind.get("ips") or []:
            if str(raw) not in ranked:
                ranked.append(str(raw))
    for raw in ranked:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            raise ValueError("indicators: not an address") from None
        if addr.is_global and (max_ips is None or len(ips) < max_ips):
            ips.add(str(addr))
    for ind in indicators:
        for h in ind.get("sha256") or []:
            if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h):
                hashes.add(h)
        kinds.update(k for k in ind.get("attack_kinds") or [] if isinstance(k, str) and re.fullmatch(r"[a-z_]{1,32}", k))
    if not ips and not hashes:
        return []
    techniques = sorted({t for k in kinds for t in attack.technique_ids(k)})
    # la versión, de la hora: rehacerla el mismo día con más indicadores la sube (los hosts saltan una versión que ya
    # tienen: revisión de código)
    return [{"id": f"decoy.{source}.{now:%Y%m%d}", "version": int(now.timestamp()),
             "description": f"Confirmed on the ASL decoy {source} on {now:%Y-%m-%d}: "
                            f"{len(ips)} attacking address(es), {len(hashes)} malicious file(s).",
             "attack": techniques, "iocs": {"ips": sorted(ips), "sha256": sorted(hashes)},
             "expires": _iso(now + ttl), "rollout": 100}]


def build(vaccines: list[dict], secret: bytes, previous: dict | None = None, pubkey: str | None = None,
          revoked: list[str] | None = None, now: datetime | None = None,
          decoy_revoked: list[str] | None = None, revocations: dict | None = None) -> dict:
    """El paquete firmado. ValueError si algo no valida o el anterior no es de esta llave."""
    from arx.modules import vaccines as vac
    now = now or _now()
    serial = 1
    if previous is not None:
        old = consensus.unseal(previous, pubkey or ed25519.public_key(secret).hex())
        if old is None or type(old.get("serial")) is not int:
            raise ValueError("previous feed: invalid signature or serial")
        serial = old["serial"] + 1
    ids = set()
    for v in vaccines:
        status, why = vac.validate(v, samples=[])
        if status != "valid":
            raise ValueError(f"{v.get('id') if isinstance(v, dict) else '?'}: {status} ({why})")
        if v["id"] in ids:
            raise ValueError(f"{v['id']}: duplicated")
        ids.add(v["id"])
    feed = {"kind": "feed", "serial": serial, "issued": _iso(now), "vaccines": vaccines,
            "revoked": sorted(set(revoked or []))}
    if decoy_revoked:
        if not all(re.fullmatch(r"[0-9a-f]{64}", k) for k in decoy_revoked):
            raise ValueError("decoy key to revoke")
        feed["decoy_revoked"] = sorted(set(decoy_revoked))
    if revocations is not None:   # 02-H6: la lista firmada de revocaciones, también en el paquete revisado
        body = consensus.unseal(revocations, ed25519.public_key(secret).hex())
        if not body or body.get("kind") != "revocations":
            raise ValueError("revocations: not signed by this master key")
        feed["revocations"] = revocations
    return consensus.seal(feed, secret)


# 0.1.2, tercera ronda (revisor de seguridad, 02-H6): la lista viaja en cada paquete delegado y es acumulativa; sin
# compactar, llegaría a los topes y ya no se podría retirar nada. Lo que ya no puede volver a valer sale de ella:
#   · una llave delegada (señuelos, red) vale como mucho MAX_TTL_DAYS desde su delegación, así que REVOCATION_RETAIN_DAYS
#     después de retirarla su delegación ya caducó en todos los hosts (con 5 días de margen para relojes y apagados);
#   · una vacuna de esos canales caduca antes (señuelos 72 h, red 7 días): `decoy.*` y `net.*`, lo mismo;
#   · un id de vacuna del canal revisado se queda: esas no caducan solas.
# Cada entrada lleva su fecha (`since`). El productor nunca firma una lista que un host rechazaría (los topes de aquí
# son los nominales; los hosts admiten bastante más, `vaccines.REVOCATIONS_HOST_*`, por si llega una más larga).
REVOCATION_RETAIN_DAYS = MAX_TTL_DAYS + 5
REVOCATIONS_MAX_KEYS = 64
REVOCATIONS_MAX_IDS = 2000
_EXPIRING_IDS = ("decoy.", "net.")


# 0.1.2 · lim-confianza (L3-3): la lista caduca (`expires`). Un Arx que ya vio una lista con fecha deja de aplicar los
# canales delegados (señuelos, red) cuando vence la última que tiene: quien retenga la nueva (el NAS y el relevo a la vez)
# solo gana hasta ese día. La maestra la vuelve a firmar con frecuencia (refresh-revocations.sh, launchd cada 3 días)
# y la publica por las dos vías: en el NAS (dentro de los paquetes) y en el relevo (publish_request).
REVOCATIONS_VALID_DAYS = 14


def revocations(secret: bytes, previous: dict | None = None, pubkey: str | None = None,
                decoy_revoked: list[str] | None = None, network_revoked: list[str] | None = None,
                revoked: list[str] | None = None, now: datetime | None = None,
                retain_days: int = REVOCATION_RETAIN_DAYS, valid_days: int | None = REVOCATIONS_VALID_DAYS,
                relay_revoked: list[str] | None = None, relay_from: str | None = None,
                reviewer_revoked: list[str] | None = None) -> dict:
    """02-H6: la lista firmada de todo lo retirado. Acumulativa (incluye lo de la anterior: una llave retirada no
    vuelve) y con serial = anterior + 1; sin lo que ya no puede volver a valer (`REVOCATION_RETAIN_DAYS`). ValueError
    si algo no tiene forma, la anterior no es de esta llave o la lista pasaría de los topes. `relay_from` (desde
    cuándo hace falta la firma del relevo) también se conserva, y solo puede adelantarse."""
    now = now or _now()
    added = {"decoy_revoked": decoy_revoked or [], "network_revoked": network_revoked or [],
             "relay_revoked": relay_revoked or [], "reviewer_revoked": reviewer_revoked or [], "revoked": revoked or []}
    serial, keep = 1, {field: set() for field in added}
    relay_from = relay_since(relay_from) if relay_from else None
    since: dict = {}
    if previous is not None:
        old = consensus.unseal(previous, pubkey or ed25519.public_key(secret).hex())
        if old is None or old.get("kind") != "revocations" or type(old.get("serial")) is not int:
            raise ValueError("previous revocations: invalid signature, kind or serial")
        serial = old["serial"] + 1
        if old.get("relay_from"):
            relay_from = relay_since(old["relay_from"], relay_from)
        for k in keep:
            keep[k] |= {x for x in old.get(k) or [] if isinstance(x, str)}
        old_since = old.get("since") if isinstance(old.get("since"), dict) else {}
        # lo de antes de las fechas cuenta desde la lista anterior (nunca se pierde antes de tiempo)
        first = str(old.get("issued") or _iso(now))[:10]
        since = {x: str(old_since.get(x) or first)[:10] for v in keep.values() for x in v}
    for k in _revoked_in(added):
        if not re.fullmatch(r"[0-9a-f]{64}", k):
            raise ValueError("a key to revoke must be 64 hex")
    for vid in revoked or []:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", vid):
            raise ValueError("a vaccine id to revoke")
    today = now.strftime("%Y-%m-%d")
    for field, new in added.items():
        for x in new:
            keep[field].add(x)
            since.setdefault(x, today)
    cut = (now - timedelta(days=retain_days)).strftime("%Y-%m-%d")
    for field in keep:
        keep[field] = {x for x in keep[field]
                       if since.get(x, today) >= cut or (field == "revoked" and not x.startswith(_EXPIRING_IDS))}
    if any(len(keep[f]) > REVOCATIONS_MAX_KEYS for f in _KEY_FIELDS) \
            or len(keep["revoked"]) > REVOCATIONS_MAX_IDS:
        raise ValueError(f"revocations: more than {REVOCATIONS_MAX_KEYS} keys or {REVOCATIONS_MAX_IDS} ids even after "
                         f"compacting: retire the reviewed vaccines in the reviewed package instead (build --revoke)")
    live = set().union(*keep.values())
    body = {"kind": "revocations", "serial": serial, "issued": _iso(now), **{k: sorted(v) for k, v in keep.items()},
            "since": {x: since.get(x, today) for x in sorted(live)}}
    if relay_from:
        body["relay_from"] = relay_from
    if valid_days:
        if not 1 <= int(valid_days) <= 60:
            raise ValueError("revocations: --valid-days between 1 and 60")
        body["expires"] = _iso(now + timedelta(days=int(valid_days)))
    return consensus.seal(body, secret)


def publish_request(secret: bytes, sealed: dict, net: str = "prod", now: datetime | None = None) -> dict:
    """L3-3: el sobre con que la maestra sube su lista al relevo (POST /network/v1/revocations): lo firma la propia
    maestra (el relevo solo admite su llave) y lleva dentro la lista sellada, que es lo que el relevo sirve tal cual."""
    if net not in ("prod", "lab"):
        raise ValueError("net is prod or lab")
    pub = ed25519.public_key(secret).hex()
    if consensus.unseal(sealed, pub) is None:
        raise ValueError("the revocations file is not signed by this master key")
    obj = {"ctx": "arx-revocations-v1", "net": net, "at": int((now or _now()).timestamp()), "node": pub,
           "revocations": sealed}
    return {"node": pub, **consensus.seal(obj, secret)}


def relay_request(secret: bytes, sealed: dict, net: str = "prod", now: datetime | None = None) -> dict:
    """El sobre con que la maestra entrega al relevo su delegación (POST /network/v1/relay-delegation)."""
    pub = ed25519.public_key(secret).hex()
    body = consensus.unseal(sealed, pub)
    if not body or body.get("kind") != "relay-delegation" or body.get("net") != net:
        raise ValueError("not a relay delegation of this master key and network")
    obj = {"ctx": "arx-relay-delegation-v1", "net": net, "at": int((now or _now()).timestamp()), "node": pub,
           "delegation": sealed}
    return {"node": pub, **consensus.seal(obj, secret)}


def post_json(url: str, body: dict, timeout: int = 20) -> tuple[int, dict]:
    import urllib.error
    import urllib.request
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1"):
        raise ValueError("the relay URL must be https")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "arx-vaccines"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status = r.read(1 << 20), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(65536), e.code
    try:
        out = json.loads(raw or b"{}")
    except ValueError:
        out = {}
    return status, out if isinstance(out, dict) else {}


def verify(sealed: dict, pubkey: str) -> dict | None:
    return consensus.unseal(sealed, pubkey)


# Verificación final: la lista firmada se compacta (35 días), así que un host que no vio una revocación volvería a
# aceptar esa llave si la maestra la delegara otra vez (la renovación de launchd sin parar, una delegación prefirmada
# con `not_before` futuro). El productor guarda el HISTORIAL de toda llave retirada (`revocations` lo apunta) y
# `delegate`/`renew` se niegan a delegar una que esté en él o en la lista vigente (`--revocations`).
LEDGER_ENV = "ARX_REVOKED_LEDGER"


def ledger_path(path: str | None = None) -> str:
    return path or os.environ.get(LEDGER_ENV) or os.path.expanduser(
        "~/Library/Application Support/arx-vaccines/revoked-keys.json")


def _revoked_in(body: dict) -> list:
    return [k for f in _KEY_FIELDS for k in body.get(f) or []]


def revoked_keys(ledger: str | None = None, revocations_file: str | None = None, pubkey: str | None = None) -> set:
    """Las llaves que no se vuelven a delegar: el historial del productor y la lista vigente. Falla cerrado: un
    historial que no se puede leer, o una lista que no firmó esta maestra, no deja delegar nada."""
    out: set = set()
    path = ledger_path(ledger)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        out |= {k for k in data.get("keys") or [] if isinstance(k, str)}
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError) as e:
        raise ValueError(f"the revoked-keys history ({path}) cannot be read: nothing is delegated ({e})") from None
    if revocations_file:
        with open(revocations_file, encoding="utf-8") as f:
            body = consensus.unseal(json.load(f), pubkey) if pubkey else None
        if not body or body.get("kind") != "revocations":
            raise ValueError("revocations: not signed by this master key: nothing is delegated")
        out |= {k for k in _revoked_in(body) if isinstance(k, str)}
    return out


def _ledger_add(keys, ledger: str | None = None) -> None:
    """Apunta en el historial (0600, solo crece) las llaves retiradas."""
    path = ledger_path(ledger)
    current = set()
    if os.path.exists(path):
        current = revoked_keys(path)
    union = sorted(current | {k for k in keys if isinstance(k, str)})
    if union == sorted(current):
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"keys": union}, f)
    os.replace(tmp, path)


def _write_json(path: str, obj) -> None:
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def _read_secret() -> bytes:
    raw = sys.stdin.readline().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", raw):
        raise SystemExit("the private key (64 hex) is expected on standard input")
    return bytes.fromhex(raw)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="feed.py", description="Arx vaccine producer (ASL side)")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", help="a directory for the key file (0600); or --keychain on macOS")
    k.add_argument("--keychain", action="store_true", help="straight into the macOS keychain, never shown")
    pk = sub.add_parser("pubkey")
    pk.add_argument("--keychain", action="store_true", required=True)
    dg = sub.add_parser("delegate", help="the master key authorizes a NAS key (decoy channel, or network authority)")
    dg.add_argument("--kind", choices=list(DELEGATIONS), default="decoy")
    dg.add_argument("--decoy-pub")
    dg.add_argument("--network-pub")
    dg.add_argument("--relay-pub")
    dg.add_argument("--reviewer-pub")
    dg.add_argument("--relay-from", metavar="ISO", help="network delegation: since when the relay must sign too")
    dg.add_argument("--net", choices=list(jury.NETS), default="prod", help="the network of a network delegation")
    dg.add_argument("--days", type=int, default=MAX_DELEGATION_DAYS)
    dg.add_argument("--serial", type=int, required=True)
    dg.add_argument("--keychain", action="store_true", help="read the master key from the keychain (else stdin)")
    dg.add_argument("--out", required=True)
    dg.add_argument("--revocations", help="the current signed revocations: a key in it is never delegated")
    dg.add_argument("--ledger", help="the history of revoked keys (default: $ARX_REVOKED_LEDGER or the arx-vaccines "
                                     "folder)")
    dk = sub.add_parser("decoy-keygen", help="the NAS key (a file 0600); its public goes to `delegate`")
    dk.add_argument("--out", required=True)
    nk = sub.add_parser("network-keygen", help="the network authority key (a file 0600); its public goes to `delegate`")
    nk.add_argument("--out", required=True)
    rk = sub.add_parser("relay-keygen", help="the relay's signing key (a file 0600, the RELAY_SIGN_KEY secret of the "
                                             "Worker); its public goes to `delegate --kind relay`")
    rk.add_argument("--out", required=True)
    ks = sub.add_parser("network-keys", help="the keys of the second signature in one go: the relay's (a file 0600) and "
                                             "the reviewer's (macOS keychain); prints their renew.conf lines")
    ks.add_argument("--out", required=True, help="a directory for the relay's key file")
    rw = sub.add_parser("review", help="show a case with vetoes (authority.py review) and sign it as the reviewer")
    rw.add_argument("case")
    rw.add_argument("-o", "--out", required=True, help="the signed review, for authority.py approve --review")
    rw.add_argument("--keychain", action="store_true", help="read the reviewer key from the keychain (else stdin)")
    ro = sub.add_parser("restore-order", help="let the relay, with a new signing key, take a copy signed with the "
                                              "previous one (authority.py restore --order)")
    ro.add_argument("copy", help="the .copy file the authority kept")
    ro.add_argument("-o", "--out", required=True)
    ro.add_argument("--net", required=True)
    ro.add_argument("--relay-pub", required=True, help="the public key the master delegated to the relay that made it")
    ro.add_argument("--hours", type=int, default=24, help="how long the order is good for (default 24, at most 168)")
    ro.add_argument("--keychain", action="store_true", help="read the master key from the keychain (else stdin)")
    rn = sub.add_parser("renew", help="every delegation with a single read of the master key")
    rn.add_argument("--keychain", action="store_true", help="read the master key from the keychain (else stdin)")
    rn.add_argument("--days", type=int, default=MAX_DELEGATION_DAYS)
    rn.add_argument("--decoy-pub", required=True)
    rn.add_argument("--decoy-serial", type=int, required=True)
    rn.add_argument("--decoy-out", required=True)
    rn.add_argument("--network-pub")
    rn.add_argument("--network-serial", type=int)
    rn.add_argument("--network-out")
    rn.add_argument("--relay-pub")
    rn.add_argument("--relay-serial", type=int)
    rn.add_argument("--relay-out")
    rn.add_argument("--reviewer-pub")
    rn.add_argument("--reviewer-serial", type=int)
    rn.add_argument("--reviewer-out")
    rn.add_argument("--relay-publish", metavar="URL", help="upload the relay delegation (…/network/v1/relay-delegation)")
    rn.add_argument("--relay-from", metavar="ISO", help="since when the relay must sign too (network delegation)")
    rn.add_argument("--revocations", help="the current signed revocations: a key in it is never delegated")
    rn.add_argument("--ledger", help="the history of revoked keys (default: $ARX_REVOKED_LEDGER or the arx-vaccines "
                                     "folder)")
    df = sub.add_parser("decoy-feed", help="on the NAS: indicators of a decoy → the signed decoy package")
    df.add_argument("--from", dest="sources", action="append", required=True)
    df.add_argument("--source", required=True, help="a neutral decoy name, e.g. d1: it is public, so never the decoy's hostname")
    df.add_argument("--key", required=True, help="the NAS key file")
    df.add_argument("--delegation", required=True)
    df.add_argument("--state", required=True, help="a file that keeps the serial")
    df.add_argument("--hours", type=int, default=DECOY_TTL_HOURS)
    df.add_argument("--revocations", help="the master's signed revocations (revocations.signed.json), carried as is")
    df.add_argument("--out", required=True)
    rv = sub.add_parser("revocations", help="the whole signed list of what is withdrawn (master key)")
    rv.add_argument("--previous", help="the last revocations file: its serial + 1 and its entries are kept")
    rv.add_argument("--pubkey", help="master public key to check --previous (default: the signer's)")
    rv.add_argument("--revoke-decoy-key", action="append", default=[])
    rv.add_argument("--revoke-network-key", action="append", default=[])
    rv.add_argument("--revoke-relay-key", action="append", default=[])
    rv.add_argument("--revoke-reviewer-key", action="append", default=[])
    rv.add_argument("--relay-from", metavar="ISO", help="since when the relay must sign too (only ever moves earlier)")
    rv.add_argument("--revoke", action="append", default=[], help="a vaccine id")
    rv.add_argument("--keychain", action="store_true", help="read the master key from the keychain (else stdin)")
    rv.add_argument("--out", required=True)
    rv.add_argument("--valid-days", type=int, default=REVOCATIONS_VALID_DAYS,
                    help="the list expires after this many days (L3-3; it must be signed again before then)")
    rv.add_argument("--publish", metavar="URL", help="also upload it to the relay (…/network/v1/revocations), signed "
                    "by the master key in the same read")
    rv.add_argument("--net", default="prod", choices=("prod", "lab"))
    rv.add_argument("--ledger", help="the history of revoked keys it adds to (default: $ARX_REVOKED_LEDGER or the "
                                     "arx-vaccines folder)")
    c = sub.add_parser("candidates")
    c.add_argument("--from", dest="sources", action="append", required=True, help="arx forensics --indicators JSON")
    c.add_argument("--source", required=True, help="a neutral decoy name, e.g. d1: it is public, so never the decoy's hostname")
    c.add_argument("--days", type=int, default=DEFAULT_TTL_DAYS)
    b = sub.add_parser("build")
    b.add_argument("--vaccines", required=True)
    b.add_argument("--previous")
    b.add_argument("--pubkey")
    b.add_argument("--revoke", action="append", default=[])
    b.add_argument("--revoke-decoy-key", action="append", default=[])
    b.add_argument("--revocations", help="the master's signed revocations file, carried inside the reviewed package")
    b.add_argument("--keychain", action="store_true", help="read the master key from the keychain (else stdin)")
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--pubkey", required=True)
    v.add_argument("feed")
    a = p.parse_args(argv)
    if a.cmd == "keygen":
        if a.keychain:
            pub = keygen_keychain()
            print(f"public key (goes into Arx, ASL_PUBKEY): {pub}")
            print(f"private key: in the keychain as {KEYCHAIN_SERVICE} / {KEYCHAIN_ACCOUNT}; never shown here")
            return 0
        if not a.out:
            raise SystemExit("--out DIR or --keychain")
        print(keygen(a.out))
        return 0
    if a.cmd == "pubkey":
        print(ed25519.public_key(keychain_secret()).hex())
        return 0
    if a.cmd == "delegate":
        pub = {"network": a.network_pub, "relay": a.relay_pub, "reviewer": a.reviewer_pub}.get(a.kind, a.decoy_pub)
        if not pub:
            raise SystemExit(f"--{a.kind}-pub is required")
        master = keychain_secret() if a.keychain else _read_secret()
        revoked = revoked_keys(a.ledger, a.revocations, ed25519.public_key(master).hex())
        _write_json(a.out, delegate(master, pub, a.days, a.serial, kind=a.kind, net=a.net, revoked=revoked,
                                    relay_from=a.relay_from))
        print(f"delegation written: {a.out} ({a.kind}, {a.days} days, serial {a.serial})")
        return 0
    if a.cmd == "renew":
        network = a.network_pub is not None
        if network and (a.network_serial is None or not a.network_out):
            raise SystemExit("--network-pub needs --network-serial and --network-out")
        relay = a.relay_pub is not None
        if relay and (a.relay_serial is None or not a.relay_out):
            raise SystemExit("--relay-pub needs --relay-serial and --relay-out")
        reviewer = a.reviewer_pub is not None
        if reviewer and (a.reviewer_serial is None or not a.reviewer_out):
            raise SystemExit("--reviewer-pub needs --reviewer-serial and --reviewer-out")
        master = keychain_secret() if a.keychain else _read_secret()           # una sola vez: un «Permitir»
        revoked = revoked_keys(a.ledger, a.revocations, ed25519.public_key(master).hex())
        signed = [(a.decoy_out, delegate(master, a.decoy_pub, a.days, a.decoy_serial, revoked=revoked))]
        if network:
            signed.append((a.network_out, delegate(master, a.network_pub, a.days, a.network_serial, kind="network",
                                                   revoked=revoked, relay_from=a.relay_from)))
        if reviewer:
            signed.append((a.reviewer_out, delegate(master, a.reviewer_pub, a.days, a.reviewer_serial, kind="reviewer",
                                                    revoked=revoked)))
        request = None
        if relay:
            sealed = delegate(master, a.relay_pub, a.days, a.relay_serial, kind="relay", revoked=revoked)
            signed.append((a.relay_out, sealed))
            request = relay_request(master, sealed)
        for path, sealed in signed:                                            # todo firmado antes de escribir nada
            _write_json(path, sealed)
        print(f"{len(signed)} delegation(s) written ({a.days} days)")
        if request is not None and a.relay_publish:
            try:
                status, out = post_json(a.relay_publish, request)
            except OSError as e:
                status, out = 0, {"error": type(e).__name__}
            print(f"relay: {status} {json.dumps(out)[:200]}")
            if not 200 <= status < 300:
                return RELAY_NOT_TAKEN
        return 0
    if a.cmd == "decoy-keygen":
        print(keygen(a.out))
        return 0
    if a.cmd == "network-keygen":
        print(keygen(a.out, "arx-network.key"))
        return 0
    if a.cmd == "relay-keygen":
        print(keygen(a.out, "arx-relay.key"))
        return 0
    if a.cmd == "network-keys":
        made = network_keys(a.out)
        print(f"relay key: {made['relay_file']} (npx wrangler secret put RELAY_SIGN_KEY < that file)\n"
              f"reviewer key: in the keychain as {REVIEWER_SERVICE} / {REVIEWER_ACCOUNT}\n"
              f"for renew.conf:\nRELAY_PUB={made['relay']}\nREVIEWER_PUB={made['reviewer']}")
        return 0
    if a.cmd == "review":
        sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "network"))
        import overrule
        with open(a.case, encoding="utf-8") as f:
            case = json.load(f)
        try:
            vetoes = overrule.open_case(case)
        except (ValueError, KeyError, TypeError) as e:
            raise SystemExit(f"{a.case}: {e}") from None
        secret = None if a.keychain else _read_secret()
        print(show_case(case, vetoes))
        print(f"Set aside these {len(vetoes)} veto(es)? Type yes to sign: ", end="", flush=True)
        if sys.stdin.readline().strip().lower() not in ("yes", "sí", "si"):
            print("nothing signed")
            return 1
        secret = secret or keychain_secret(REVIEWER_SERVICE, REVIEWER_ACCOUNT)
        _write_json(a.out, overrule.sign(case, secret, int(_now().timestamp())))
        print(f"signed: {a.out}")
        return 0
    if a.cmd == "restore-order":
        sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "network"))
        import relaycopy
        if not 1 <= a.hours <= 168:
            raise SystemExit("--hours: from 1 to 168")
        try:
            reader, _ = relaycopy.read(a.copy, a.net, a.relay_pub)
        except (ValueError, KeyError, TypeError) as e:
            raise SystemExit(f"{a.copy}: {e}") from None
        secret = None if a.keychain else _read_secret()
        made = datetime.fromtimestamp(reader.at, timezone.utc)
        print(f"copy {reader.id} ({a.net}) of {made:%Y-%m-%d %H:%M} UTC")
        print("\n".join(f"  {part}: {n}" for part, n in sorted(reader.rows.items())))
        print("Let the relay start from it? Type yes to sign: ", end="", flush=True)
        if sys.stdin.readline().strip().lower() not in ("yes", "sí", "si"):
            print("nothing signed")
            return 1
        _write_json(a.out, relaycopy.order(reader, secret or keychain_secret(), int(_now().timestamp()), a.hours * 3600))
        print(f"signed: {a.out}")
        return 0
    if a.cmd == "decoy-feed":
        inds = []
        for path in a.sources:
            with open(path, encoding="utf-8") as f:
                inds.append(json.load(f))
        with open(a.key, encoding="ascii") as f:
            secret = bytes.fromhex(f.read().strip())
        with open(a.delegation, encoding="utf-8") as f:
            deleg = json.load(f)
        try:
            with open(a.state, encoding="utf-8") as f:
                serial = int(json.load(f).get("serial") or 0) + 1
        except (OSError, ValueError):
            serial = 1
        rev = None
        if a.revocations:
            try:
                with open(a.revocations, encoding="utf-8") as f:
                    rev = json.load(f)
            except (OSError, ValueError):
                rev = None   # sin la lista, el paquete sale igual: cada host ya guarda lo que retiró antes
        out = decoy_feed(inds, a.source, secret, deleg, serial, a.hours, revoked=rev)
        payload = verify(out["feed"], ed25519.public_key(secret).hex())
        digest = decoy_digest(payload, deleg)
        try:
            with open(a.state, encoding="utf-8") as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = {}
        last = _parse_iso(prev.get("at")) if isinstance(prev, dict) else None
        if (isinstance(prev, dict) and prev.get("digest") == digest and last is not None
                and _now() - last < timedelta(hours=DECOY_REISSUE_HOURS)):
            # lo mismo que hace un rato: cada host lo volvería a comprobar contra sus binarios para nada
            print(f"decoy package {serial - 1} unchanged: nothing written")
            return 0
        _write_json(a.out, out)
        _write_json(a.state, {"serial": serial, "digest": digest, "at": _iso(_now())})
        print(f"decoy package {serial}: {len(payload['vaccines'])} vaccine(s) → {a.out}")
        return 0
    if a.cmd == "revocations":
        prev = None
        if a.previous:
            with open(a.previous, encoding="utf-8") as f:
                prev = json.load(f)
        secret = keychain_secret() if a.keychain else _read_secret()
        sealed = revocations(secret, prev, a.pubkey, a.revoke_decoy_key, a.revoke_network_key, a.revoke,
                             valid_days=a.valid_days, relay_revoked=a.revoke_relay_key, relay_from=a.relay_from,
                             reviewer_revoked=a.revoke_reviewer_key)
        body = verify(sealed, ed25519.public_key(secret).hex())
        request = publish_request(secret, sealed, a.net) if a.publish else None
        old = verify(prev, a.pubkey or ed25519.public_key(secret).hex()) if prev else {}
        # el historial ANTES que la lista: lo que la compactación saca de la lista no se pierde para `delegate`
        _ledger_add([k for b in (old or {}, body) for k in _revoked_in(b)], a.ledger)
        _write_json(a.out, sealed)
        print(f"revocations {body['serial']}: {len(body['decoy_revoked'])} decoy key(s), "
              f"{len(body['network_revoked'])} network key(s), {len(body['relay_revoked'])} relay key(s), "
              f"{len(body['reviewer_revoked'])} reviewer key(s), {len(body['revoked'])} vaccine(s) → {a.out}"
              + (f", valid until {body['expires']}" if body.get("expires") else ""))
        if request is not None:
            status, out = post_json(a.publish, request)
            print(f"relay: {status} {json.dumps(out)[:200]}")
            if not 200 <= status < 300:
                return 1
        return 0
    if a.cmd == "candidates":
        inds = []
        for path in a.sources:
            with open(path, encoding="utf-8") as f:
                inds.append(json.load(f))
        print(json.dumps(candidates(inds, a.source, a.days), indent=1))
        return 0
    if a.cmd == "build":
        with open(a.vaccines, encoding="utf-8") as f:
            vs = json.load(f)
        prev = None
        if a.previous:
            with open(a.previous, encoding="utf-8") as f:
                prev = json.load(f)
        secret = keychain_secret() if a.keychain else _read_secret()
        rev = None
        if a.revocations:
            with open(a.revocations, encoding="utf-8") as f:
                rev = json.load(f)
        sealed = build(vs if isinstance(vs, list) else [vs], secret, prev, a.pubkey, a.revoke,
                       decoy_revoked=a.revoke_decoy_key, revocations=rev)
        _write_json(a.out, sealed)
        print(f"signed: {a.out}")
        return 0
    with open(a.feed, encoding="utf-8") as f:
        feed = verify(json.load(f), a.pubkey)
    if feed is None:
        print("INVALID signature")
        return 1
    print(json.dumps({"serial": feed.get("serial"), "issued": feed.get("issued"),
                      "vaccines": [(x.get("id"), len((x.get("iocs") or {}).get("ips") or []),
                                    len((x.get("iocs") or {}).get("sha256") or [])) for x in feed.get("vaccines") or []],
                      "revoked": feed.get("revoked")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
