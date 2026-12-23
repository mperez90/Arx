"""Arx · isolate: aislar un servidor desde su proveedor, ordenado por el testigo (rc10, plan 4b)

Sobre un kernel comprometido nada de lo que haga el propio servidor es de fiar: un rootkit puede deshacer el nftables
de Arx. Lo que no puede deshacer es el cortafuegos de la nube, que no está en su máquina. El testigo guarda el token
del proveedor (nunca el servidor vigilado) y, ante un aviso crítico de rootkit que le llega por la cadena sellada de
ese servidor:

  1. crea un cortafuegos «arx-isolate-…» que solo deja entrar la gestión (SSH desde las redes que digas) y salir el
     latido hacia el testigo y el DNS del proveedor;
  2. se lo pone al servidor, y DESPUÉS le quita los demás (en Hetzner las reglas de varios cortafuegos se suman: con
     el viejo puesto, el aislamiento no aislaría; sin ninguno, todo quedaría abierto);
  3. pide un snapshot forense del disco.

Por defecto pregunta (te avisa con la orden exacta); en modo automático lo hace solo. Deshacer vuelve a poner los
cortafuegos de antes y borra el de aislamiento; el snapshot se queda.

Proveedores: Hetzner Cloud (API v1). La interfaz es pequeña para añadir otros.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from arx import config

HETZNER_API = "https://api.hetzner.cloud/v1"
HETZNER_DNS = ("185.12.64.1/32", "185.12.64.2/32", "2a01:4ff:ff00::add:1/128", "2a01:4ff:ff00::add:2/128")
TIMEOUT_S = 20
ACTION_WAIT_S, ACTION_POLL_S = 90, 1.0
CONF = "isolate.json"
TOKENS = "isolate-tokens.json"


class IsolateError(Exception):
    pass


# ── el proveedor ──────────────────────────────────────────────────────────────
class Hetzner:
    def __init__(self, token: str, request=None):
        self.token = token
        self._request = request or self._urllib

    def _urllib(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(HETZNER_API + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.token}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
                raw = r.read(1 << 20)
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read(65536) or b"{}").get("error") or {}
            except ValueError:
                err = {}
            raise IsolateError(f"HTTP {e.code}: {err.get('code') or ''} {err.get('message') or ''}".strip()) from None
        except (urllib.error.URLError, OSError) as e:
            raise IsolateError(f"{type(e).__name__}: {e}") from None
        return json.loads(raw or b"{}")

    def server(self, sid: int) -> dict:
        return self._request("GET", f"/servers/{int(sid)}", None).get("server") or {}

    def firewalls_of(self, sid: int) -> list[int]:
        fws = ((self.server(sid).get("public_net") or {}).get("firewalls")) or []
        return sorted(int(f["id"]) for f in fws if isinstance(f, dict) and f.get("id"))

    def create_firewall(self, name: str, rules: list[dict]) -> int:
        out = self._request("POST", "/firewalls", {"name": name, "rules": rules,
                                                   "labels": {"arx": "isolate"}})
        fid = (out.get("firewall") or {}).get("id")
        if not fid:
            raise IsolateError("the provider did not return the new firewall")
        return int(fid)

    def firewall_named(self, name: str) -> int | None:
        """El cortafuegos con ese nombre (uno creado por un aislamiento que no llegó a apuntar su id), o None."""
        out = self._request("GET", f"/firewalls?name={urllib.parse.quote(name, safe='')}", None)
        ids = [int(f["id"]) for f in out.get("firewalls") or [] if isinstance(f, dict) and f.get("id")
               and f.get("name") == name]
        return ids[0] if len(ids) == 1 else None

    def _wait(self, out: dict, timeout: float = ACTION_WAIT_S) -> None:
        """Las acciones de Hetzner son asíncronas: hasta que una termina, la siguiente no debe empezar (quitar el
        cortafuegos viejo antes de que el nuevo esté puesto dejaría el servidor sin ninguno: todo abierto)."""
        ids = [a.get("id") for a in (out.get("actions") or ([out["action"]] if out.get("action") else []))
               if isinstance(a, dict) and a.get("id")]
        end = time.monotonic() + timeout
        for aid in ids:
            while True:
                act = self._request("GET", f"/actions/{int(aid)}", None).get("action") or {}
                if act.get("status") == "success":
                    break
                if act.get("status") == "error":
                    raise IsolateError(f"provider action failed: {(act.get('error') or {}).get('message') or '?'}")
                if time.monotonic() > end:
                    raise IsolateError("provider action did not finish in time")
                time.sleep(ACTION_POLL_S)

    def apply(self, fid: int, sid: int) -> None:
        self._wait(self._request("POST", f"/firewalls/{int(fid)}/actions/apply_to_resources",
                                 {"apply_to": [{"type": "server", "server": {"id": int(sid)}}]}))

    def remove(self, fid: int, sid: int) -> None:
        self._wait(self._request("POST", f"/firewalls/{int(fid)}/actions/remove_from_resources",
                                 {"remove_from": [{"type": "server", "server": {"id": int(sid)}}]}))

    def delete_firewall(self, fid: int) -> None:
        self._request("DELETE", f"/firewalls/{int(fid)}", None)

    def snapshot(self, sid: int, description: str) -> int | None:
        out = self._request("POST", f"/servers/{int(sid)}/actions/create_image",
                            {"type": "snapshot", "description": description[:100]})
        img = (out.get("image") or {}).get("id")
        return int(img) if img else None


def rules(keep: list[str], witness_ips: list[str], witness_port: int) -> list[dict]:
    """Entra solo SSH desde lo que digas; sale solo el latido al testigo y el DNS del proveedor."""
    out = []
    if keep:
        out.append({"direction": "in", "protocol": "tcp", "port": "22", "source_ips": keep,
                    "description": "arx isolate: management"})
    if witness_ips:
        out.append({"direction": "out", "protocol": "tcp", "port": str(int(witness_port)),
                    "destination_ips": witness_ips, "description": "arx isolate: beat to the witness"})
    for proto in ("udp", "tcp"):
        out.append({"direction": "out", "protocol": proto, "port": "53", "destination_ips": list(HETZNER_DNS),
                    "description": "arx isolate: provider DNS"})
    return out


def _cidrs(values) -> list[str]:
    out = []
    for v in values or []:
        n = ipaddress.ip_network(str(v).strip(), strict=False)
        out.append(str(n))
    return out


# ── la configuración del testigo ──────────────────────────────────────────────
def load(base: Path) -> dict:
    d = config.read_json(base / CONF, {})
    return d if isinstance(d, dict) else {}


def save(base: Path, data: dict) -> None:
    config.write_json(base / CONF, data)


def token(base: Path, provider: str = "hetzner") -> str | None:
    d = config.read_json(base / TOKENS, {})
    v = d.get(provider) if isinstance(d, dict) else None
    return v if isinstance(v, str) and v else None


LOCK = "isolate"
UNDO_WAIT_S = 30.0     # deshacer espera como mucho esto a un aislamiento en curso; después lo dice y no toca nada


def _locked(base: Path, timeout: float | None = None):
    """El cerrojo de isolate.json y de las llamadas al proveedor, el mismo para el testigo y para la CLI."""
    return config.locked(LOCK, timeout=timeout, where=base)


def set_token(base: Path, value: str, provider: str = "hetzner") -> None:
    path = base / TOKENS
    with _locked(base):
        d = config.read_json(path, {})
        d = d if isinstance(d, dict) else {}
        d[provider] = value
        config.write_json(path, d)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def configure(base: Path, aid: str, server_id: int, keep, witness_ips, witness_port: int, auto: bool) -> dict:
    entry = {"provider": "hetzner", "server_id": int(server_id), "keep": _cidrs(keep),
             "witness_ips": _cidrs(witness_ips), "witness_port": int(witness_port), "mode": "auto" if auto else "ask"}
    if not entry["keep"]:
        raise IsolateError("--keep: at least one network for SSH management, or you lock yourself out too")
    with _locked(base):
        data = load(base)
        data[aid] = {**(data.get(aid) or {}), **entry}
        save(base, data)
        return data[aid]


def forget(base: Path, aid: str) -> bool:
    """Quita la configuración de ese servidor; False si está aislado o con un aislamiento en curso (antes, deshacerlo)."""
    with _locked(base):
        data = load(base)
        e = data.get(aid) or {}
        if e.get("isolated") or e.get("in_progress") or e.get("undoing"):
            return False
        data.pop(aid, None)
        save(base, data)
        return True


# ── aislar y deshacer ─────────────────────────────────────────────────────────
def _benign(err: IsolateError, *words: str) -> bool:
    return any(w in str(err) for w in words)


def _api(base: Path, e: dict, api):
    if api is not None:
        return api
    tok = token(base, e.get("provider", "hetzner"))
    if not tok:
        raise IsolateError("no provider token on this witness")
    return Hetzner(tok)


def isolate(base: Path, aid: str, host: str, reason: str, api=None, snapshot: bool = True,
            wait: float | None = None) -> dict:
    """Aislado solo cuando TODO se hizo: el cortafuegos nuevo puesto y los viejos fuera. Mientras, queda «en curso» y
    un reintento sigue desde donde se quedó; si poner el nuevo falla, se borra (revisión de rc10: un fallo a medias lo
    daba por aislado para siempre con el servidor abierto). Todo bajo el cerrojo del testigo (el mismo que deshacer y
    configurar), y lo que se va a hacer se apunta antes de cada llamada: en ningún paso, ni si el proceso muere a la
    mitad, el servidor queda sin cortafuegos del proveedor. El snapshot, después y fuera del cerrojo (tarda)."""
    with _locked(base, wait):
        data = load(base)
        e = data.get(aid)
        if not e:
            raise IsolateError("no isolation configured for this server")
        if e.get("isolated"):
            return e["isolated"]
        if e.get("undoing"):
            raise IsolateError("an undo of this server's isolation did not finish: run it again first (--undo)")
        api = _api(base, e, api)
        sid = int(e["server_id"])
        rec = e.get("in_progress")
        if not rec:
            safe = "".join(c for c in host.lower() if c.isalnum() or c == "-")[:40] or aid[:12]
            rec = {"at": int(time.time()), "firewall": None, "name": f"arx-isolate-{safe}-{int(time.time())}",
                   "previous": api.firewalls_of(sid), "reason": reason[:300], "snapshot": None, "removed": [],
                   "applied": False}
            e["in_progress"] = rec
            save(base, data)             # antes de tocar nada: deshacer y reintentar saben qué había
        if rec.get("firewall") is None:
            found = getattr(api, "firewall_named", None)
            fid = found(rec["name"]) if callable(found) and rec.get("name") else None   # creado y sin apuntar
            rec["firewall"] = fid if fid is not None else api.create_firewall(
                rec.get("name") or f"arx-isolate-{aid[:12]}-{int(time.time())}",
                rules(e.get("keep") or [], e.get("witness_ips") or [], e.get("witness_port") or 8445))
            save(base, data)
        if not rec.get("applied"):
            try:
                api.apply(rec["firewall"], sid)          # primero el nuevo…
            except IsolateError as err:
                if not _benign(err, "already"):
                    try:
                        api.delete_firewall(rec["firewall"])
                    except IsolateError:
                        pass
                    e.pop("in_progress", None)
                    save(base, data)
                    raise
            rec["applied"] = True
            save(base, data)
        for old in rec.get("previous") or []:            # …después fuera los demás (sus reglas se sumarían)
            if old == rec["firewall"] or old in rec["removed"]:
                continue
            try:
                api.remove(old, sid)
            except IsolateError as err:
                if not _benign(err, "already", "not_found", "not found"):
                    save(base, data)
                    raise                                # sigue «en curso»: el reintento continúa aquí
            rec["removed"].append(old)
            save(base, data)
        e.pop("in_progress", None)
        e["isolated"] = rec
        save(base, data)
    if snapshot and rec.get("snapshot") is None:
        try:
            snap, why = api.snapshot(sid, f"arx forensic: {host} {time.strftime('%Y-%m-%d %H:%M')} UTC"), None
        except IsolateError as err:
            snap, why = None, str(err)[:200]
        with _locked(base, wait):                        # releído: lo que haya cambiado entretanto (un deshacer)
            data = load(base)
            cur = (data.get(aid) or {}).get("isolated")
            if isinstance(cur, dict) and cur.get("firewall") == rec["firewall"]:
                cur["snapshot"] = snap
                if why:
                    cur["snapshot_error"] = why
                save(base, data)
                rec = cur
            else:
                rec = {**rec, "snapshot": snap, **({"snapshot_error": why} if why else {})}
    return rec


def undo(base: Path, aid: str, api=None, wait: float = UNDO_WAIT_S) -> dict:
    """Vuelven los cortafuegos de antes y después se quita el de aislamiento (nunca al revés: el servidor quedaría sin
    ninguno). Bajo el mismo cerrojo que aislar: si hay un aislamiento en curso, espera como mucho `wait` y, si no
    acaba, lo dice sin tocar nada. Lo que se va haciendo queda apuntado («undoing»): un reintento sigue desde ahí."""
    try:
        with _locked(base, wait):
            return _undo(base, aid, api)
    except config.LockTimeout:
        raise IsolateError("this server's isolation is still being applied: nothing was changed; try the undo again "
                           "in a minute") from None


def _undo(base: Path, aid: str, api) -> dict:
    data = load(base)
    e = data.get(aid) or {}
    rec = e.get("undoing") or e.get("isolated") or e.get("in_progress")
    if not rec:
        raise IsolateError("this server is not isolated")
    api = _api(base, e, api)
    sid = int(e["server_id"])
    if not e.get("undoing"):
        e["undoing"] = rec
        e.pop("isolated", None)
        e.pop("in_progress", None)
        save(base, data)                 # antes de la primera llamada: un reintento sabe que se estaba deshaciendo
    back = rec.setdefault("put_back", [])
    for old in rec.get("removed") or []:
        if old in back:
            continue
        try:
            api.apply(old, sid)          # primero los de antes…
        except IsolateError as err:
            if not _benign(err, "already"):
                save(base, data)
                raise
        back.append(old)
        save(base, data)
    if rec.get("firewall") is not None:
        try:
            api.remove(rec["firewall"], sid)     # …después fuera el aislamiento (si llegó a ponerse)
        except IsolateError as err:
            if not _benign(err, "already", "not_found", "not found", "not applied"):
                save(base, data)
                raise
        try:
            api.delete_firewall(rec["firewall"])
        except IsolateError:
            pass                         # quitado del servidor ya no aísla; borrarlo es limpieza
    e.pop("undoing", None)
    e["last_undo"] = int(time.time())
    save(base, data)
    return rec
