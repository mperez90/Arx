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


def set_token(base: Path, value: str, provider: str = "hetzner") -> None:
    path = base / TOKENS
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
    data = load(base)
    data[aid] = {**(data.get(aid) or {}), **entry}
    save(base, data)
    return data[aid]


# ── aislar y deshacer ─────────────────────────────────────────────────────────
def _benign(err: IsolateError, *words: str) -> bool:
    return any(w in str(err) for w in words)


def isolate(base: Path, aid: str, host: str, reason: str, api=None, snapshot: bool = True) -> dict:
    """Aislado solo cuando TODO se hizo: el cortafuegos nuevo puesto y los viejos fuera. Mientras, queda «en curso» y
    un reintento sigue desde donde se quedó; si poner el nuevo falla, se borra (revisión de rc10: un fallo a medias lo
    daba por aislado para siempre con el servidor abierto)."""
    data = load(base)
    e = data.get(aid)
    if not e:
        raise IsolateError("no isolation configured for this server")
    if e.get("isolated"):
        return e["isolated"]
    if api is None:
        tok = token(base, e.get("provider", "hetzner"))
        if not tok:
            raise IsolateError("no provider token on this witness")
        api = Hetzner(tok)
    sid = int(e["server_id"])
    rec = e.get("in_progress")
    if not rec:
        before = api.firewalls_of(sid)
        safe = "".join(c for c in host.lower() if c.isalnum() or c == "-")[:40] or aid[:12]
        fid = api.create_firewall(f"arx-isolate-{safe}-{int(time.time())}",
                                  rules(e.get("keep") or [], e.get("witness_ips") or [], e.get("witness_port") or 8445))
        rec = {"at": int(time.time()), "firewall": fid, "previous": before, "reason": reason[:300], "snapshot": None,
               "removed": [], "applied": False}
        e["in_progress"] = rec
        save(base, data)                 # antes de tocar nada más: deshacer y reintentar saben qué había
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
    if snapshot and rec.get("snapshot") is None:
        try:
            rec["snapshot"] = api.snapshot(sid, f"arx forensic: {host} {time.strftime('%Y-%m-%d %H:%M')} UTC")
        except IsolateError as err:
            rec["snapshot_error"] = str(err)[:200]
    e.pop("in_progress", None)
    e["isolated"] = rec
    save(base, data)
    return rec


def undo(base: Path, aid: str, api=None) -> dict:
    data = load(base)
    e = data.get(aid) or {}
    rec = e.get("isolated") or e.get("in_progress")
    if not rec:
        raise IsolateError("this server is not isolated")
    if api is None:
        tok = token(base, e.get("provider", "hetzner"))
        if not tok:
            raise IsolateError("no provider token on this witness")
        api = Hetzner(tok)
    sid = int(e["server_id"])
    for old in rec.get("removed") or []:
        try:
            api.apply(old, sid)          # primero los de antes…
        except IsolateError as err:
            if not _benign(err, "already"):
                raise
    try:
        api.remove(rec["firewall"], sid)     # …después fuera el aislamiento (si llegó a ponerse)
    except IsolateError as err:
        if not _benign(err, "already", "not_found", "not found", "not applied"):
            raise
    try:
        api.delete_firewall(rec["firewall"])
    except IsolateError:
        pass                             # quitado del servidor ya no aísla; borrarlo es limpieza
    e.pop("isolated", None)
    e.pop("in_progress", None)
    e["last_undo"] = int(time.time())
    save(base, data)
    return rec
