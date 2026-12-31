"""Arx · console.web — la pantalla de la consola ligera (W10, 0.1.0).

Solo en 127.0.0.1 (8446 por defecto): desde fuera, por un túnel SSH (`ssh -L 8446:127.0.0.1:8446 consola`) o por un
proxy inverso con TLS (`--behind-tls`). Lo que se ve son los datos que el testigo ya guarda de cada servidor (su
último latido, la copia encadenada de su registro, el resumen de la consola, las alertas del testigo).

Defensas, todas a la vez:
  · `Host` tiene que ser uno de los permitidos (contra DNS rebinding); `Origin`, si viene, también.
  · Entrar pide una passkey (WebAuthn, con PIN o huella) o la clave de la consola + su código TOTP, nunca solo el
    código (revisión 0.1.2, 01-M3); los fallos cuentan por dirección, con retroceso. Luego una cookie HttpOnly y
    SameSite=Strict (en disco, su sha256).
  · Todo POST: JSON (`Content-Type: application/json`, que un formulario de otro sitio no puede mandar), la sesión y
    el token CSRF en `X-Arx-CSRF`.
  · CSP sin nada en línea, `nosniff`, sin referrer, sin marcos; la API sin caché.
  · La pantalla pinta todo con textContent (una prueba lo comprueba): un nombre de proceso con HTML es texto.
  · Cuerpos de 16 KB como mucho, conexiones limitadas y con plazo.
"""
from __future__ import annotations

import contextlib
import http.server
import ipaddress
import json
import os
import re
import threading
import time
import urllib.parse
from importlib import resources
from pathlib import Path

from arx.console.auth import COOKIE, IDLE_S, Auth
from arx.redact import printable

DEFAULT_UI = "127.0.0.1:8446"
MAX_BODY = 16 * 1024
MAX_CONCURRENT = 16
CONN_TIMEOUT_S = 20
PAGE = 100
TAIL_BYTES = 4 * 1024 * 1024
SEVS = ("info", "low", "med", "high", "crit")
ACTIONS = ("undo", "authorize", "mute", "block", "hold", "permanent", "lift", "confirm", "contain", "work_close")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/static/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
_AID_RE = re.compile(r"^[0-9a-f]{32}$")


def _static(name: str) -> bytes:
    return resources.files("arx.console").joinpath("static", name).read_bytes()


def _txt(v, n: int = 300) -> str:
    return printable(str(v if v is not None else ""))[:n]


def _d(v) -> dict:
    """Lo que manda un host es dato hostil: un dict donde se espera, o vacío (un entero en «pending» no tumba la
    vista de toda la flota)."""
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def _tail_lines(path: Path, before: int | None, want: int, keep) -> tuple[list[dict], int | None]:
    """Hasta `want` líneas JSON que `keep` acepta, de la más nueva hacia atrás, empezando antes del byte `before`.
    Devuelve (filas, cursor para la página anterior o None)."""
    try:
        size = path.stat().st_size
    except OSError:
        return [], None
    end = size if before is None else max(0, min(int(before), size))
    out: list[dict] = []
    read = 0
    with open(path, "rb") as f:
        buf = b""
        pos = end
        while pos > 0 and len(out) < want and read < TAIL_BYTES:
            step = min(65536, pos)
            pos -= step
            f.seek(pos)
            chunk = f.read(step)
            read += step
            buf = chunk + buf
            parts = buf.split(b"\n")
            buf = parts[0]               # la primera puede estar cortada: espera al bloque anterior
            offs = pos + len(parts[0]) + 1
            rows = []
            for raw in parts[1:]:
                rows.append((offs, raw))
                offs += len(raw) + 1
            for off, raw in reversed(rows):
                if not raw.strip():
                    continue
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(obj, dict) and (row := keep(obj)) is not None:
                    row["_off"] = off
                    out.append(row)
                    if len(out) >= want:
                        return out, off
        if pos > 0:
            # tope de lectura por petición: lo que queda antes empieza en la primera línea entera leída
            return out, pos + len(buf) + 1
        if buf.strip() and len(out) < want:
            try:
                obj = json.loads(buf)
                if isinstance(obj, dict) and (row := keep(obj)) is not None:
                    row["_off"] = 0
                    out.append(row)
            except ValueError:
                pass
    return out, None


# verificación O-N6: el 421 sin más no decía qué falta
HOST_HINT = ("this name is not allowed, or it came without X-Forwarded-Proto: https. Behind a TLS proxy, run arx console "
             "init --host <name> --behind-tls, and make the proxy pass Host, X-Forwarded-Proto and X-Forwarded-For "
             "(manual, section 11.15)")

class Console:
    """Lo que la pantalla pregunta al testigo."""

    def __init__(self, witness, auth: Auth, hosts: list[str], port: int, behind_tls: bool = False):
        self.w, self.auth, self.behind_tls = witness, auth, behind_tls
        self.loopback = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        self.hosts = self.loopback | {h for h in hosts if h}
        self.origins = {f"http://{h}" for h in self.hosts} | {f"https://{h}" for h in self.hosts}
        self._counts: dict[str, tuple[int, float, dict]] = {}   # aid → (líneas, cuándo, recuento de 24 h)

    def webauthn_for(self, host: str) -> tuple[str, set[str]]:
        """(rpId, orígenes válidos) de una passkey para quien entra por ese `Host` (ya comprobado). El rpId es el
        nombre sin puerto; por un nombre de fuera, solo https (lo sirve el proxy con TLS); en este mismo host, http."""
        name = host.rsplit(":", 1)[0].strip("[]") if not host.startswith("[") else host[1:host.index("]")]
        if host in self.loopback:
            return name, {f"http://{host}"}
        return name, {f"https://{host}"}

    def _counts_24h(self, a: dict, now: float) -> dict:
        """Incidentes de las últimas 24 h por gravedad; se recalcula si llegaron líneas o pasó un minuto."""
        hit = self._counts.get(a["id"])
        if hit and hit[0] == a.get("copy_lines", 0) and now - hit[1] < 60:
            return hit[2]
        counts = dict.fromkeys(SEVS, 0)
        rows, _ = _tail_lines(self.w._copy_path(a["id"]), None, 2000, lambda o: self._sev_since(o, now - 86400))
        for r in rows:
            counts[r["sev"]] = counts.get(r["sev"], 0) + 1
        self._counts[a["id"]] = (a.get("copy_lines", 0), now, counts)
        return counts

    # flota
    def fleet(self) -> list[dict]:
        now = time.time()
        out = []
        with self.w.lock:
            agents = list(self.w.agents.values())
        for a in sorted(agents, key=lambda x: str(x.get("host"))):
            if a.get("status") == "removed":
                continue
            last, cs = _d(a.get("last")), _d(a.get("console_state"))
            counts = self._counts_24h(a, now)
            out.append({
                "id": a["id"], "host": _txt(a.get("host"), 80), "status": _txt(a.get("status"), 20),
                "seen_s": int(now - float(a.get("last_rx") or now)), "interval": a.get("interval"),
                "version": _txt(last.get("version") or a.get("version"), 30), "enforce": bool(last.get("enforce")),
                "state": _txt(last.get("state"), 20), "paused": bool(last.get("pause")),
                "stalled": bool(_d(last.get("guard")).get("stalled")),
                "incidents_24h": counts, "pending": len(_l(cs.get("pending"))),
                "undoable": len(_l(cs.get("undoable"))), "hardening": cs.get("hardening")
                if isinstance(cs.get("hardening"), int) else None,
                "actions": bool(cs.get("actions")), "muted": bool(cs.get("muted")), "brake": bool(cs.get("brake")),
                "console": bool(a.get("console"))})
        return out

    @staticmethod
    def _sev_since(o: dict, since: float):
        try:
            from datetime import datetime
            t = datetime.fromisoformat(str(o.get("at"))).timestamp()
        except ValueError:
            return None
        if t < since or o.get("kind") != "incident":
            return None
        sev = o.get("sev") if o.get("sev") in SEVS else "info"
        return {"sev": sev}

    def host(self, aid: str) -> dict | None:
        with self.w.lock:
            a = self.w.agents.get(aid)
            if a is None:
                return None
            a = json.loads(json.dumps(a))
        last, cs = _d(a.get("last")), _d(a.get("console_state"))
        sensors = {**{k: bool(v) for k, v in _d(last.get("sensors")).items() if isinstance(k, str)},
                   **{k: _txt(v, 32) for k, v in _d(cs.get("sensors")).items() if isinstance(k, str)}}
        return {
            "id": aid, "host": _txt(a.get("host"), 80), "status": _txt(a.get("status"), 20),
            "paired": _txt(a.get("paired"), 40), "seen_s": int(time.time() - float(a.get("last_rx") or time.time())),
            "version": _txt(last.get("version") or a.get("version"), 30), "enforce": bool(last.get("enforce")),
            "boot_id": _txt(last.get("boot_id"), 40), "uptime_s": last.get("uptime_s"),
            "sensors": {_txt(k, 30): v for k, v in list(sensors.items())[:30]},
            "watch": {_txt(k, 30): _txt(v, 30) for k, v in (last.get("watch") or {}).items()} if isinstance(
                last.get("watch"), dict) else {},
            "chain": {"seq": _d(a.get("chain")).get("seq"), "lines": a.get("copy_lines", 0)},
            "pending": [{k: _txt(p.get(k), 300) for k in ("id", "kind", "sev", "detail", "action", "at")}
                        for p in _l(cs.get("pending"))[:50] if isinstance(p, dict)],
            "undoable": [{k: _txt(u.get(k), 300) for k in ("id", "kind", "detail", "since", "until")}
                         for u in _l(cs.get("undoable"))[:50] if isinstance(u, dict)],
            "decisions": [{"group": _txt(e.get("group"), 100), "detail": _txt(e.get("detail"), 600),
                           "since": _txt(e.get("since"), 32),
                           "n": e.get("n") if isinstance(e.get("n"), int) and 0 <= e["n"] < 10000 else 0}
                          for e in _l(cs.get("decisions"))[:50] if isinstance(e, dict)],
            "hardening": cs.get("hardening") if isinstance(cs.get("hardening"), int) else None,
            "actions": bool(cs.get("actions")), "muted": bool(cs.get("muted")), "brake": bool(cs.get("brake")),
            # 0.1.2 (01-M2): si en ese servidor aflojar es una petición que se confirma por otro camino, y las que esperan
            "loosen": "confirm" if cs.get("loosen") == "confirm" else "code",
            "confirm": [{"id": _txt(e.get("id"), 12), "what": _txt(e.get("what"), 300), "via": _txt(e.get("via"), 20)}
                        for e in _l(cs.get("confirm"))[:50] if isinstance(e, dict)],
            "results": [{k: _txt(r.get(k), 400) for k in ("id", "msg", "at")} | {"ok": bool(r.get("ok"))}
                        for r in (a.get("console_results") or [])[-20:]],
            "queued": len(a.get("console_queue") or []),
            # 0.1.3 (F5): the accounts and the work windows of that server
            "users": [{"name": _txt(u.get("name"), 32), "level": u.get("level") if u.get("level") in (0, 1, 2, 3, 4) else 0,
                       "level_name": _txt(u.get("level_name"), 20), "phrase": _txt(u.get("phrase"), 160),
                       "because": _txt(u.get("because"), 200),
                       "signals": [_txt(x, 200) for x in _l(u.get("signals"))[:3]]}
                      for u in _l(cs.get("users"))[:50] if isinstance(u, dict)],
            "windows": [{"id": _txt(w.get("id"), 8), "account": _txt(w.get("account"), 32),
                         "until": w.get("until") if isinstance(w.get("until"), int) else 0,
                         "since": w.get("since") if isinstance(w.get("since"), int) else 0,
                         "reason": _txt(w.get("reason"), 200), "closed_by": _txt(w.get("closed_by"), 40),
                         "signals": [_txt(x, 30) for x in _l(w.get("signals"))[:3]],
                         **{k: w.get(k) if isinstance(w.get(k), int) and 0 <= w[k] < 10000 else 0
                            for k in ("proposed", "dangerous", "attack")}}
                        for w in _l(cs.get("windows"))[:20] if isinstance(w, dict)],
            "custody": self._custody(cs.get("custody")),
        }

    @staticmethod
    def _custody(d) -> dict | None:
        """0.1.3: what that server has in custody, to be looked at."""
        if not isinstance(d, dict):
            return None

        def rows(key: str, text: dict, nums: tuple) -> list[dict]:
            return [{**{k: _txt(x.get(k), n) for k, n in text.items()},
                     **{k: x.get(k) if type(x.get(k)) is int and 0 <= x[k] < 1 << 40 else 0 for k in nums},
                     **({"on": bool(x.get("on"))} if key == "readers" else {})}
                    for x in _l(d.get(key))[:20] if isinstance(x, dict)]
        return {"closed": bool(d.get("closed")), "roots": rows("roots", {"path": 200, "by": 32}, ("since",)),
                "readers": rows("readers", {"unit": 80, "path": 200}, ()),
                "rooms": rows("rooms", {"id": 12, "account": 32, "path": 200}, ("since", "kib")),
                "requests": rows("requests", {"id": 12, "by": 32, "what": 300}, ("signs", "left"))}

    def incidents(self, aid: str, before: int | None, sev: str | None, kind: str | None) -> dict | None:
        with self.w.lock:
            if aid not in self.w.agents:
                return None
        from arx.export import schema
        floor = SEVS.index(sev) if sev in SEVS else 0

        def keep(o):
            if o.get("kind") in ("chain_genesis", "chain_seal"):
                return None
            ev = schema.event_of(o)
            if not ev or SEVS.index(ev.get("sev") if ev.get("sev") in SEVS else "info") < floor:
                return None
            if kind and ev.get("kind") != kind:
                return None
            return {"at": _txt(ev.get("at"), 40), "sev": _txt(ev.get("sev"), 8), "kind": _txt(ev.get("kind"), 60),
                    "detail": _txt(ev.get("detail"), 1000), "why": _txt(ev.get("why"), 600),
                    "fp": _txt(ev.get("fp"), 64), "seq": ev.get("seq"),
                    "action": {k: _txt(v, 300) for k, v in (ev.get("action") or {}).items()},
                    "mitre": [{"id": _txt(m.get("id"), 20), "name": _txt(m.get("name"), 120)}
                              for m in ev.get("mitre") or [] if isinstance(m, dict)][:6],
                    "target": {_txt(k, 40): _txt(v, 300) for k, v in list((ev.get("target") or {}).items())[:20]}}
        rows, cursor = _tail_lines(self.w._copy_path(aid), before, PAGE, keep)
        for r in rows:
            r.pop("_off", None)
        return {"rows": rows, "before": cursor}

    def witness_events(self, before: int | None) -> dict:
        def keep(o):
            return {k: _txt(o.get(k), 400) for k in ("at", "host", "sev", "text")}
        rows, cursor = _tail_lines(self.w.base / "events.jsonl", before, PAGE, keep)
        for r in rows:
            r.pop("_off", None)
        return {"rows": rows, "before": cursor}


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "arx-console"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    # respuesta
    def _headers(self, status: int, ctype: str, length: int, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.close_connection = True

    def _json(self, status: int, obj, extra: dict | None = None) -> None:
        # <, > y & escapados también: aunque algo tratara la respuesta como HTML, no habría etiquetas
        data = json.dumps(obj, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e") \
            .replace("&", "\\u0026").encode()
        self._headers(status, "application/json", len(data), extra)
        self.wfile.write(data)

    # comprobaciones
    def _host_ok(self) -> bool:
        c, host = self.server.console, self.headers.get("Host") or ""
        if host not in c.hosts:
            return False
        # por un nombre de fuera, solo si el proxy dice que llegó por https. Revisión 0.1.2 (S12): un Host que no es de
        # este mismo host implica TLS, se haya puesto --behind-tls o no (sin él: cookie sin Secure, sesión de 7 días y
        # todos compartiendo 127.0.0.1 en el retroceso)
        if host not in c.loopback and self.headers.get("X-Forwarded-Proto") != "https":
            return False
        return True

    def _outside(self) -> bool:
        return (self.headers.get("Host") or "") not in self.server.console.loopback

    def _local(self) -> bool:
        """Por el túnel SSH: desde este host, con un Host de este host y sin proxy delante. Verificación S-N7: detrás
        de un proxy con TLS, nunca (nginx por defecto reescribe Host a 127.0.0.1 y no añade X-Forwarded-For)."""
        if self.server.console.behind_tls:
            return False
        return str(self.client_address[0]) in ("127.0.0.1", "::1") and not self._outside() \
            and not self.headers.get("X-Forwarded-For")

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin in self.server.console.origins

    def _token(self) -> str | None:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def _session(self) -> dict | None:
        s = self.server.console.auth.session(self._token())
        if s is not None:
            try:
                self.server.console.w.screen_seen()   # alguien mira: los servidores vuelven pronto
            except Exception:  # noqa: BLE001
                pass
        return s

    def _ip(self) -> str:
        """La dirección de quien entra, para contar SUS fallos. Detrás del proxy con TLS, la que el proxy apunta (la
        última de X-Forwarded-For, y solo si quien conecta es este mismo host: nadie más puede decirlo)."""
        peer = str(self.client_address[0])
        if (self.server.console.behind_tls or self._outside()) and peer in ("127.0.0.1", "::1"):
            last = (self.headers.get("X-Forwarded-For") or "").rsplit(",", 1)[-1].strip()
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                pass
        return peer

    def _logged(self, r, c) -> None:
        """Contesta a un intento de entrar: la sesión, o por qué no (y cuánto tiene que esperar ESA dirección)."""
        if isinstance(r, str):
            if r == "closed_now":           # el intento que cerró la clave por fallos: un aviso, no uno por intento
                _notify_closed()
                r = "closed"
            wait = c.auth.wait_for(self._ip()) if r in ("wait", "bad", "closed") else 0
            return self._json(403, {"error": r, "wait_s": wait})
        token, csrf = r
        return self._json(200, {"ok": True, "csrf": csrf}, {"Set-Cookie": self._cookie(token, IDLE_S)})

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.server.console.behind_tls or self._outside() else ""
        return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def _body(self) -> dict | None:
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return None
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY:
            return None
        try:
            obj = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return None
        return obj if isinstance(obj, dict) else None

    # métodos
    def do_GET(self):  # noqa: N802
        if not self._host_ok():
            return self._json(421, {"error": "host", "hint": HOST_HINT})
        u = urllib.parse.urlsplit(self.path)
        if u.path in STATIC:
            name, ctype = STATIC[u.path]
            data = _static(name)
            return self._headers(200, ctype, len(data)) or self.wfile.write(data)
        if u.path == "/api/session":
            s = self._session()
            # 01-L6: sin sesión no se dice cuánto bloqueo queda (ni que lo hay): solo qué formas de entrar existen
            out = {"logged": bool(s), "csrf": s.get("csrf") if s else None, "methods": self.server.console.auth.methods()}
            if s and s.get("person"):
                out["person"] = s["person"]   # 0.1.3 (F5): who is in
            if self.server.console.behind_tls and not self._outside() and self.headers.get("X-Forwarded-For"):
                out["proxy_host"] = True    # O11: el proxy manda «Host: 127.0.0.1»: las passkeys no funcionarán así
            return self._json(200, out)
        if not u.path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if self._session() is None:
            return self._json(401, {"error": "login"})
        q = urllib.parse.parse_qs(u.query)
        c = self.server.console
        aid = (q.get("id") or [""])[0]
        before = (q.get("before") or [None])[0]
        before = int(before) if before and before.isdigit() else None
        if u.path == "/api/fleet":
            return self._json(200, {"hosts": c.fleet(), "limit": _limit()})
        if u.path == "/api/host":
            h = c.host(aid) if _AID_RE.fullmatch(aid) else None
            return self._json(200, h) if h else self._json(404, {"error": "unknown server"})
        if u.path == "/api/incidents":
            sev, kind = (q.get("sev") or [None])[0], (q.get("kind") or [None])[0]
            r = c.incidents(aid, before, sev, kind[:60] if kind else None) if _AID_RE.fullmatch(aid) else None
            return self._json(200, r) if r is not None else self._json(404, {"error": "unknown server"})
        if u.path == "/api/witness":
            return self._json(200, c.witness_events(before))
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._host_ok():
            return self._json(421, {"error": "host", "hint": HOST_HINT})
        if not self._origin_ok():
            return self._json(403, {"error": "origin"})
        body = self._body()
        if body is None:
            return self._json(400, {"error": "json"})
        c = self.server.console
        path = urllib.parse.urlsplit(self.path).path
        agent = self.headers.get("User-Agent") or ""
        rp_id, origins = c.webauthn_for(self.headers.get("Host") or "")
        tls = self._outside() or c.behind_tls
        if path == "/api/login/begin":      # las opciones para firmar con una passkey
            r = c.auth.begin(self._ip(), rp_id)
            if r == "other_name":           # O12: hay passkeys, pero para otro nombre: dilo
                return self._json(403, {"error": "other_name", "names": c.auth.passkey_names()})
            return self._json(200, r) if isinstance(r, dict) else self._logged(r, c)
        if path == "/api/login":
            if body.get("id") is not None:
                return self._logged(c.auth.login_passkey(body, self._ip(), agent, origins, rp_id, tls), c)
            return self._logged(c.auth.login_password(body.get("password"), body.get("code"), self._ip(), agent,
                                                      self._local(), tls), c)
        if path == "/api/passkey/begin":    # dar de alta una passkey con el código de `arx console passkey`
            r = c.auth.enroll_begin(body.get("code"), self._ip(), rp_id)
            return self._json(200, r) if isinstance(r, dict) else self._logged(r, c)
        if path == "/api/passkey/finish":
            return self._logged(c.auth.enroll_finish(body.get("code"), body, self._ip(), agent, origins, rp_id, tls), c)
        s = self._session()
        if s is None:
            return self._json(401, {"error": "login"})
        if not c.auth.csrf_ok(s, self.headers.get("X-Arx-CSRF")):
            return self._json(403, {"error": "csrf"})
        if path == "/api/logout":
            c.auth.logout(self._token())
            return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
        if path == "/api/action":
            aid, action = str(body.get("id") or ""), str(body.get("action") or "")
            ref, code = str(body.get("ref") or ""), str(body.get("code") or "")
            from arx.console import relay
            if not _AID_RE.fullmatch(aid) or action not in ACTIONS or not relay.valid_ref(action, ref) or \
                    (code and not re.fullmatch(r"[0-9]{6}", code)):
                return self._json(400, {"error": "bad action"})
            ok, out = c.w.queue_action(aid, action, ref, code, person=s.get("person"),
                                       not_mine=action == "contain" and body.get("not_mine") is True)
            return self._json(200 if ok else 409, {"ok": ok, "queued": out} if ok else {"ok": False, "error": out})
        return self._json(404, {"error": "not found"})


def _limit() -> dict:
    from arx.modules import witness_server
    return {"max": None if witness_server._fleet_licensed() else witness_server.CONSOLE_LITE_MAX}


def _notify_closed() -> None:
    """100 fallos de clave o código en 30 días: alguien prueba a entrar. Esa forma se cierra y se avisa por los canales
    de este host (si los hay); con una passkey se sigue entrando."""
    try:
        from arx import notify
        from arx.i18n import tr
        if notify.channels():
            notify.send(tr("🖥 Arx console: 100 failed logins with the key and code in 30 days. That way in is closed "
                           "until you set a new key (arx console password); a passkey still works. Someone is trying "
                           "to get into the console."), budget_s=10)
    except Exception:  # noqa: BLE001
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, addr, console: Console):
        self.console = console
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        super().__init__(addr, _Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(CONN_TIMEOUT_S)
        with contextlib.suppress(OSError):
            self.RequestHandlerClass(request, client_address, self)

    def handle_error(self, request, client_address):
        return


def parse_ui(text: str | None) -> tuple[str, int]:
    text = (text or DEFAULT_UI).strip()
    host, _, port = text.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("the console screen only listens on 127.0.0.1 (use an SSH tunnel or a reverse proxy)")
    return ("127.0.0.1" if host == "localhost" else host), int(port or 8446)


def start(witness, base: Path, ui: str | None = None) -> Server:
    """Arranca la pantalla en un hilo (desde `arx console serve`). Devuelve el servidor."""
    from arx import config
    host, port = parse_ui(ui)
    c = config.read_json(base / "console.json", {}) or {}
    console = Console(witness, Auth(base, behind_tls=bool(c.get("behind_tls"))), list(c.get("hosts") or []), port,
                      bool(c.get("behind_tls")))
    cls = Server
    if ":" in host:
        import socket

        class cls(Server):  # noqa: N801
            address_family = socket.AF_INET6
    srv = cls((host, port), console)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 1.0}, name="arx-console-ui",
                     daemon=True).start()
    os.environ.setdefault("ARX_CONSOLE_UI", f"{host}:{srv.server_address[1]}")
    return srv
