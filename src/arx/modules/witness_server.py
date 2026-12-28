"""Arx · witness_server: el testigo externo (W8, 0.1.0)

Corre en OTRO host (`arx witness serve`, o como servicio con `arx witness install`), sin root y sin subprocesos. Los
servidores protegidos le envían su latido firmado con las líneas nuevas de su registro de incidentes. El testigo:

  · verifica la firma (Ed25519, la llave pública que recibió al emparejar), que el número de latido crece (nada se
    repite) y que el registro sigue la cadena desde su ancla: orden, cabezas y sellos con la llave que avanza;
  · guarda su copia del registro (lo que llegó ya no se puede borrar desde el servidor protegido);
  · te avisa por sus canales (los de Arx en este host, si los tiene; siempre en el journal y en events.jsonl) cuando:
      - un servidor se calla (sin latido en 3 intervalos): parado, congelado, sin red o caído;
      - Arx se para sin ser un reinicio, un apagado o tu pausa; o se desinstala;
      - el guardián deja de barrer aunque el proceso siga (colgado, SIGSTOP);
      - la cadena del registro se rompe, se recorta, vuelve atrás o empieza de nuevo; o el propio Arx anota que
        alguien tocó su registro;
      - se pierde un sensor, se pasa a solo observar, o el host se reinicia sin aviso;
      - alguien declara una pausa (si no fuiste tú, alguien con root lo está preparando);
      - llega un latido con otra firma o repetido.
  · con un servidor que vuelve, te dice cuánto estuvo callado.

HTTPS con un certificado propio (lo genera `openssl` al instalar); los servidores lo fijan por su sha256 al emparejar,
sin CA. El emparejamiento usa un código de un solo uso, 15 minutos (`arx witness pair`).
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config, consensus, runcmd
from arx.i18n import tr
from arx.modules import isolate, life, logchain, outscan, vitals
from arx.redact import printable
from arx.textio import textread

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

DEFAULT_PORT = 8445
# Tercera revisión de L3 (T3): lo que este testigo sabe hacer y el servidor necesita saber. «kd2»: verificar la llave
# del registro con la derivación v2 (0.1.2, sin la cabeza); un servidor no pasa a ella hasta que TODOS sus testigos la
# anuncian (uno ≤ 0.1.1.1 no la anuncia y daría por falsificada cada línea)
CAPS = ("kd2", "rekey", "fs1", "audit1")   # 0.1.2 (gatesign): «rekey», seguir una llave del registro sustituida (log_rekey);
# 0.1.3: «fs1», comprobar los sellos por línea (fsseal) con lo que llega en `fs`
SILENT_FACTOR = 3
MIN_SILENT_S = life.QUIET_S            # 0.1.3 (A31): las mismas reglas que el relevo (life.py)
SILENT_HIGH_S = life.QUIET_HIGH_S      # y sube si otros servidores de la misma red siguen contestando
LIFE_LOST_S = 900                      # sin la marca de vida que traía, aunque lata
RESTART_GRACE_S = 180
UPGRADE_GRACE_S = 600           # una actualización del paquete: parar, sustituir, volver a arrancar
REBOOT_GRACE_S = 1200
SHUTDOWN_UP_S = 600     # tras un «shutdown» sin el arranque siguiente, cuándo se mira si el servidor sigue contestando
PAUSE_GRACE_S = 120
REALERT_S = 3600
SKEW_S = 300
MAX_BODY = 2 * 1024 * 1024
MAX_ENTRIES = 400
# W10: la consola ligera es este mismo testigo con pantalla (console.json en su directorio)
CONSOLE_LITE_MAX = 5            # hosts sin licencia Business
CONSOLE_SUMMARY_MAX = 64 * 1024
CONSOLE_QUEUE_MAX = 10
CONSOLE_RESULTS_MAX = 50
CONSOLE_ACTION_TTL_S = 600      # lo que un host no recogió en 10 min caduca (el código ya no valdría)
PAIR_TTL_S = 900
PAIR_FAILS = 10                 # códigos equivocados por IP en 10 minutos
PAIR_FAIL_WINDOW_S = 600
PAIR_FAIL_IPS_MAX = 4096        # W1: direcciones con fallos recordadas a la vez
SKELETON_PAGE_MAX = 2000        # revisión C1: certificados por página del esqueleto (sin tope en total)
MAX_CONCURRENT = 32
CONN_TIMEOUT_S = 15
MONITOR_EVERY_S = 10
# rc10 (4b): la vista desde fuera. Cada 6 h ± 30 % llama a los 65.535 puertos TCP del servidor y avisa de los que
# contestan sin que el servidor los declare; lo sospechoso se confirma tras el latido siguiente.
SCAN_EVERY_S = 6 * 3600
NETLOG_KEEP = 48                 # cabezas del registro de la red que se guardan de cada servidor
SCAN_FIRST_S = (600, 1800)       # el primero, entre 10 y 30 min después de verlo (no todos a la vez al arrancar)
HIDDEN_REALERT_S = 24 * 3600
_HEX = re.compile(r"^[0-9a-f]+$")


def base_dir() -> Path:
    """El estado del testigo: el del servicio instalado (`arx witness install`) si existe; si no, junto al de Arx."""
    env = os.environ.get("ARX_WITNESS_DIR")
    if env:
        return Path(env)
    if Path(STATE, "tls").is_dir():
        return Path(STATE)
    return config.state_dir() / "witness"


def _json_write(path: Path, data) -> None:
    """Escritura atómica. Quien escribe aquí es el usuario del testigo (la CLI baja a él antes: drop_privileges)."""
    config.write_json(path, data)


@contextlib.contextmanager
def _flock(base: Path, name: str):
    if fcntl is None:
        yield
        return
    base.mkdir(parents=True, exist_ok=True)
    fd = os.open(base / f".{name}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _hex(v, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and bool(_HEX.match(v))


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _net_of(ip) -> str | None:
    """La red de una dirección, en grueso (/16, o /32 en IPv6): dos servidores del mismo sitio."""
    try:
        a = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    return str(ipaddress.ip_network(f"{a}/{16 if a.version == 4 else 32}", strict=False))


def _mins(s: float) -> str:
    return f"{max(0, int(s // 60))} min"


# ── emparejar: códigos de un solo uso ────────────────────────────────────────
def new_code(base: Path | None = None, now: float | None = None) -> str:
    """Un código de 80 bits, 15 minutos, un uso. Solo se guarda su hash."""
    base = base or base_dir()
    now = time.time() if now is None else now
    raw = base64.b32encode(secrets.token_bytes(10)).decode()
    code = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
    with _flock(base, "pair"):
        path = base / "pairing.json"
        codes = {k: v for k, v in (config.read_json(path, {}) or {}).items()
                 if isinstance(v, (int, float)) and v > now}
        codes[hashlib.sha256(code.encode()).hexdigest()] = now + PAIR_TTL_S
        _json_write(path, codes)
    return code


def _take_code(base: Path, code: str, now: float) -> bool:
    h = hashlib.sha256(str(code).strip().upper().encode()).hexdigest()
    with _flock(base, "pair"):
        path = base / "pairing.json"
        codes = config.read_json(path, {}) or {}
        exp = codes.pop(h, None)
        _json_write(path, {k: v for k, v in codes.items() if isinstance(v, (int, float)) and v > now})
    return isinstance(exp, (int, float)) and exp > now


# ── el testigo ───────────────────────────────────────────────────────────────
SOON_S = 10                 # con la pantalla abierta, cada cuánto vuelve el servidor (soon_hint)
SCREEN_ACTIVE_S = 120       # la pantalla refresca cada 15 s: dos minutos sin nada es que nadie mira


def _checked(gate: dict) -> bool:
    """¿El gate de ese latido ya comprobó su estado? (uno que arranca sin poder hacerlo aún, «unavailable», lo dice
    después: el TPM que vuelve, o el conjunto fijado que recibe)"""
    auth = gate.get("auth") if isinstance(gate, dict) else None
    return not (isinstance(auth, dict) and auth.get("state") == "unavailable")


def _auth_went_back(old, new) -> bool:
    """¿El resumen del verificador del gate bajó de un arranque al siguiente?"""
    if not (isinstance(old, dict) and isinstance(new, dict)):
        return False
    if old.get("governs") and not new.get("governs"):
        return True
    for k in ("counters", "sk"):
        a, b = old.get(k) or {}, new.get(k) or {}
        if not (isinstance(a, dict) and isinstance(b, dict)):
            continue
        for name, v in a.items():
            try:
                if int(b.get(name, -1)) < int(v):
                    return True
            except (TypeError, ValueError):
                continue
    return False


def _lines_from(path, start: int = 0):
    """(línea sin salto, offset tras ella) desde `start`, sin cargar el fichero."""
    with open(path, "rb") as f:
        f.seek(start)
        off = start
        for raw in f:
            off += len(raw)
            yield raw.rstrip(b"\n"), off


class Witness:
    anchor_fetch = None   # L3-2: quién pregunta al relevo por el ancla de una cadena (las pruebas lo sustituyen)
    node_fetch = None     # revisión A6: y por las cadenas que registró la llave de red de un nodo

    def __init__(self, base: Path | None = None, notify_fn=None, now_fn=None, quiet: bool = False):
        self.base = base or base_dir()
        (self.base / "agents").mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.now = now_fn or time.time
        self.notify_fn = notify_fn
        self.quiet = quiet
        self.agents = self._load()
        self._fails: dict[str, list[float]] = {}
        self.up = 0.0                  # desde cuándo escucha: lo que calló con el testigo parado no cuenta
        self._crits = 0                # avisos críticos dichos (para no contar dos veces el mismo suceso)
        self._screen_at = 0.0          # la última petición con sesión en la pantalla (soon_hint)
        c = config.read_json(self.base / "console.json", {})
        self.console = c if isinstance(c, dict) and c.get("enabled") else None

    # estado
    def _load(self) -> dict:
        a = config.read_json(self.base / "agents.json", {})
        return a if isinstance(a, dict) else {}

    def _save(self) -> None:
        _json_write(self.base / "agents.json", self.agents)

    def _copy_path(self, aid: str) -> Path:
        return self.base / "agents" / f"{aid}.jsonl"

    # avisos
    def alert(self, a: dict, sev: str, key: str | None, text: str, throttle: float = REALERT_S) -> bool:
        """Un aviso: al journal, a events.jsonl y a tus canales. La misma clave no se repite antes de `throttle`."""
        now = self.now()
        sent = a.setdefault("alerted", {})
        if key and now - float(sent.get(key) or 0) < throttle:
            return False
        if key:
            sent[key] = now
        self._crits += sev == "crit"
        host = printable(a.get("host") or a.get("id", "?")[:12])
        line = tr("🔭 Witness · {host}: {msg}", host=host, msg=text)
        rec = {"at": _iso(now), "agent": a.get("id"), "host": a.get("host"), "sev": sev, "key": key, "text": text}
        try:
            config.append_line(self.base / "events.jsonl", json.dumps(rec, ensure_ascii=False))
        except OSError:
            pass
        if not self.quiet:
            print(f"[{sev}] {line}", flush=True)
        if sev in ("med", "high", "crit"):
            try:
                if self.notify_fn is not None:
                    self.notify_fn(line)
                else:
                    from arx import notify
                    if notify.channels():
                        notify.send(line, budget_s=20)
            except Exception:  # avisar nunca tumba al testigo
                pass
        return True

    def event(self, a: dict, text: str) -> None:
        self.alert(a, "info", None, text)

    # emparejar
    def pair(self, body: dict, ip: str = "?") -> tuple[int, dict]:
        status, out = self._pair(body, ip)
        if isinstance(out, dict):
            out["caps"] = list(CAPS)
        return status, out

    def _fail(self, ip: str, fails: list[float], now: float) -> None:
        """W1: un fallo de emparejamiento más de `ip`. Lo de más de PAIR_FAIL_WINDOW_S se poda y, con más de
        PAIR_FAIL_IPS_MAX direcciones, se olvidan las que llevan más tiempo sin fallar."""
        with self.lock:
            self._fails.pop(ip, None)
            self._fails[ip] = (fails + [now])[-PAIR_FAILS:]   # al final: el orden es el de su último fallo
            if len(self._fails) > PAIR_FAIL_IPS_MAX:
                for k in [k for k, v in self._fails.items() if not v or now - v[-1] >= PAIR_FAIL_WINDOW_S]:
                    del self._fails[k]
                while len(self._fails) > PAIR_FAIL_IPS_MAX:
                    del self._fails[next(iter(self._fails))]

    def _pair(self, body: dict, ip: str = "?") -> tuple[int, dict]:
        now = self.now()
        fails = [t for t in self._fails.get(ip, []) if now - t < PAIR_FAIL_WINDOW_S]
        if len(fails) >= PAIR_FAILS:
            return 429, {"ok": False, "error": "too many attempts"}
        pub, host, anchor = body.get("pub"), body.get("host"), body.get("anchor") or {}
        if not _hex(pub, 64) or not isinstance(host, str) or not isinstance(anchor, dict):
            return 400, {"ok": False, "error": "bad request"}
        # prueba de posesión de la llave privada (revisión de seguridad, fase 3): con un código válido y la pública de
        # otro servidor se podía sobrescribir su registro
        from arx import ed25519
        from arx.modules import witness
        proof = body.get("proof")
        try:
            proved = _hex(proof, 128) and ed25519.verify(bytes.fromhex(pub), witness.pair_message(body.get("code") or "",
                                                                                                  pub),
                                                         bytes.fromhex(proof))
        except (ValueError, TypeError):
            proved = False
        if not proved:
            self._fail(ip, fails, now)
            return 403, {"ok": False, "error": "no proof of key"}
        node = body.get("node")
        if node is not None:
            # revisión A6: el emparejamiento lo firma también la llave de red del nodo (la del relevo): así el testigo
            # pregunta al relevo por TODAS las cadenas de ese nodo y por sus puntos de control
            pubh = body.get("public") if isinstance(body.get("public"), dict) else {}
            try:
                node_ok = _hex(node, 64) and _hex(body.get("node_sig"), 128) and ed25519.verify(
                    bytes.fromhex(node), witness.pair_node_message(body.get("code") or "", pub, pubh.get("id"),
                                                                   pubh.get("pk0")),
                    bytes.fromhex(body["node_sig"]))
            except (ValueError, TypeError):
                node_ok = False
            if not node_ok:
                self._fail(ip, fails, now)
                return 403, {"ok": False, "error": "no proof of node key"}
        if not _take_code(self.base, str(body.get("code") or ""), now):
            self._fail(ip, fails, now)
            return 403, {"ok": False, "error": tr("unknown or expired pairing code")}
        aid = hashlib.sha256(bytes.fromhex(pub)).hexdigest()[:32]
        if self.console is not None and (self.agents.get(aid) or {}).get("status") in (None, "removed", "uninstalled"):
            live = [x for x, v in self.agents.items() if x != aid and v.get("status") not in ("removed", "uninstalled")]
            if len(live) >= CONSOLE_LITE_MAX and not _fleet_licensed():
                return 403, {"ok": False, "error": tr("this console already watches {n} servers: more need an Arx "
                                                      "Business license on the console host", n=len(live))}
        chain = {}
        if (_hex(anchor.get("id"), 32) and isinstance(anchor.get("ep"), int) and anchor["ep"] >= 0
                and _hex(anchor.get("key"), 64) and isinstance(anchor.get("seq"), int) and _hex(anchor.get("head"), 64)):
            chain = {"id": anchor["id"], "seq": anchor["seq"], "head": anchor["head"], "ep": anchor["ep"],
                     "key": anchor["key"], "anchor": dict(anchor)}
        try:
            interval = max(15, min(600, int(body.get("interval") or 60)))
        except (TypeError, ValueError):
            interval = 60
        public = self._public_history(body)   # 0.1.2 · lim-confianza (L3-2)
        if public and isinstance(body.get("cert_last"), dict) and isinstance(body["cert_last"].get("next"), str):
            # revisión C1: los certificados que lleguen en los latidos los firma la pública que anunció el último del
            # esqueleto (el esqueleto, por páginas, demuestra que se llega a él desde pk0)
            chain["pk"] = body["cert_last"]["next"]
            chain["pk0"] = public["pk0"]
        with self.lock:
            old = self.agents.get(aid)
            for b in self.agents.values():        # la misma cadena, con otra llave en el disco (life: «otherkey»)
                if chain and b["id"] != aid and (b.get("chain") or {}).get("id") == chain["id"] \
                        and b.get("status") not in ("removed", "uninstalled"):
                    self.alert(b, "crit", "otherkey", life.words({"t": "otherkey", "at": now}))
            a = {"id": aid, "pub": pub, "host": host[:128], "paired": _iso(now), "interval": interval,
                 "version": str(body.get("version") or "")[:40], "chain": chain, "hseq": 0, "last_rx": now,
                 "last": {"boot_id": body.get("boot_id")}, "status": "ok", "alerted": {}, "copy_lines": 0}
            if old:
                a["copy_lines"] = old.get("copy_lines", 0)
            if self.console is not None:
                a["console"] = True
            if public:
                a["public"] = public
            self.agents[aid] = a
            seen = self._seen_before(aid, host[:128])
            self._save()
            self.alert(a, "med", None, tr("now under this witness (paired{again})",
                                          again=tr(" again") if old else ""))
            if public and not public.get("ok"):
                self.alert(a, "crit", "public_history", tr("its incident log before this pairing does not match the "
                                                           "public seal it started with: that history was rewritten "
                                                           "({why})", why=printable(str(public.get("why")))[:160]))
            elif public and public.get("published") is False:
                self.alert(a, "crit", "public_anchor", tr("the public key of its incident log is not the one the Arx "
                                                          "network relay received when the log started: the log was "
                                                          "replaced before this pairing"))
            if public and public.get("replaced"):
                self.alert(a, "crit", "chain_replaced", tr("this server's network key registered {n} other incident "
                                                           "log(s) before this one: its log was replaced (deleted and "
                                                           "started over) before this pairing",
                                                           n=len(public["replaced"])))
            old_chain = ((old or {}).get("chain") or {}).get("id")
            if old and old_chain and chain.get("id") and old_chain != chain["id"]:
                self.alert(a, "crit", "repair_other_chain", tr("paired again with ANOTHER incident log chain than the "
                                                               "one this witness already watched: the log was replaced"))
            if public and public.get("ok") and not public.get("complete"):
                self.event(a, tr("checking the incident log history before this pairing: {n} of {t} certificates",
                                 n=public.get("checked_n", 0), t=public.get("total", 0)))
        out = {"ok": True, "agent": aid, "witness": os.uname().nodename if hasattr(os, "uname") else "witness",
               **({"console": True} if self.console is not None else {})}
        if seen is not None:
            # 0.1.2 (gatesign): lo que este testigo vio del Arx anterior de ese host, firmado con su llave propia y atado a
            # este emparejamiento (código, la pública nueva y el pin de este testigo)
            try:
                from arx import ed25519
                from arx.modules import gatesign
                own_pin = pin_of(tls_paths(self.base)[0])
                statement = {"ctx": gatesign.SEEN_CTX, "code": str(body.get("code") or "").strip().upper(), "pub": pub,
                             "pin": own_pin, "host": host[:128], "seen": seen}
                msg = gatesign.seen_statement(statement["code"], pub, own_pin, host[:128], seen)
                out["seen"], out["seen_sig"] = statement, ed25519.sign(sign_key(self.base), msg).hex()
            except (OSError, ValueError):
                pass
        return 200, out

    def _seen_before(self, aid: str, host: str) -> dict | None:
        """The last agent with that host name that is not this one: what this witness saw of it (and of its end)."""
        prev = [v for x, v in self.agents.items() if x != aid and isinstance(v, dict) and v.get("host") == host]
        if not prev:
            return None
        last = max(prev, key=lambda v: float(v.get("last_rx") or 0))
        rem = last.get("removed") if isinstance(last.get("removed"), dict) else {}
        return {"agent": last.get("id"), "status": last.get("status"), "permit": rem.get("permit") is True,
                "who": rem.get("who"), "at": rem.get("at"), "last_rx": last.get("last_rx"),
                "witness": os.uname().nodename if hasattr(os, "uname") else "witness"}

    def _public_history(self, body: dict) -> dict | None:
        """L3-2 y revisión C1/A6: lo anterior a emparejarse. Con la pública inicial del sello público (`public`) y sus
        certificados de época (`certs`: la primera página; el resto llega en los latidos, sin tope), comprueba que esa
        historia es la que se firmó entonces, desde el primero; con el relevo de la red de Arx, que la pública es la que
        recibió él al empezar, que sus puntos de control casan con los certificados y que el registro no está detrás
        de ellos; y, con la llave de red del nodo, que no registró antes otra cadena. None si no lo trae."""
        pub, certs = body.get("public"), body.get("certs")
        if not isinstance(pub, dict) or not _hex(pub.get("id"), 32) or not _hex(pub.get("pk0"), 64):
            return None
        certs = certs if isinstance(certs, list) else []
        try:
            total = max(len(certs), int(body.get("certs_total") or len(certs)))
        except (TypeError, ValueError):
            total = len(certs)
        anchor = body.get("anchor") if isinstance(body.get("anchor"), dict) else {}
        head_seq = anchor.get("seq") if isinstance(anchor.get("seq"), int) else None
        got = self.anchor_fetch(pub["id"]) if self.anchor_fetch else None   # el servicio (serve) pregunta al relevo
        points = [p for p in (got or {}).get("points") or [] if isinstance(p, dict)] if isinstance(got, dict) else []
        rep = logchain.verify_skeleton(certs, pub["pk0"], pub["id"], points=points, head_seq=head_seq,
                                       complete=len(certs) >= total)
        out = {"id": pub["id"], "pk0": pub["pk0"], "ok": bool(rep.get("ok")), "why": rep.get("why"),
               "certified_to": rep.get("certified_to"), "from_start": True, "restarts": rep.get("restarts", 0),
               "checked": _iso(self.now()), "total": total, "checked_n": len(certs),
               "complete": len(certs) >= total, "skel": rep.get("state"), "matched": rep.get("matched", 0)}
        if points:
            out["points"] = points[-500:]
        last = body.get("cert_last")
        if out["complete"] and isinstance(last, dict) and certs and certs[-1] != last:
            out.update(ok=False, why="the last certificate it announced is not the last one of its history")
        if isinstance(got, dict) and _hex(got.get("pk0"), 64):
            out["published"] = got["pk0"] == pub["pk0"]
            out["published_at"] = got.get("rx_at")
        # revisión de L3 (R7): la llave de red que cuenta es la que el relevo tiene como dueña de la cadena, no la que dice
        # el servidor; si no coinciden, es otro nodo diciendo que es este
        node = got.get("node") if isinstance(got, dict) and _hex(got.get("node"), 64) else body.get("node")
        if isinstance(got, dict) and _hex(got.get("node"), 64) and _hex(body.get("node"), 64) \
                and got["node"] != body["node"]:
            out.update(ok=False, why="the Arx network relay has this log under another node key")
        if _hex(node, 64) and self.node_fetch:
            listed = self.node_fetch(node)
            chains = [c for c in (listed or {}).get("chains") or [] if isinstance(c, dict)] \
                if isinstance(listed, dict) else []
            mine = next((c for c in chains if c.get("chain") == pub["id"]), None)
            others = [c.get("chain") for c in chains if c.get("chain") != pub["id"]
                      and (mine is None or (c.get("rx_at") or 0) <= (mine.get("rx_at") or 0))]
            out["node"] = node
            if others:
                out["replaced"] = others[:20]
        return out

    def _skeleton_page(self, a: dict, page) -> dict | None:
        """Revisión C1: una página más del esqueleto de certificados (en el latido), desde donde se quedó la anterior."""
        pubh = a.get("public") or {}
        if not isinstance(page, dict) or not pubh or pubh.get("complete") or not pubh.get("ok"):
            return None
        certs = page.get("certs")
        if page.get("from") != pubh.get("checked_n") or not isinstance(certs, list) or not certs \
                or len(certs) > SKELETON_PAGE_MAX:
            return {"skel_next": pubh.get("checked_n")}
        lo, hi = certs[0].get("seq") if isinstance(certs[0], dict) else None, \
            certs[-1].get("seq") if isinstance(certs[-1], dict) else None
        pts = [p for p in pubh.get("points") or [] if isinstance(lo, int) and isinstance(hi, int)
               and lo <= p.get("seq", -1) <= hi]
        rep = logchain.verify_skeleton(certs, pubh["pk0"], pubh["id"], points=pts, state=pubh.get("skel"),
                                       complete=int(pubh.get("checked_n") or 0) + len(certs) >= int(pubh.get("total")
                                                                                                  or 0))
        pubh["skel"] = rep.get("state")
        pubh["checked_n"] = int(pubh.get("checked_n") or 0) + len(certs)
        pubh["certified_to"] = rep.get("certified_to")
        pubh["matched"] = int(pubh.get("matched") or 0) + rep.get("matched", 0)
        if not rep.get("ok"):
            pubh.update(ok=False, why=rep.get("why"))
            self.alert(a, "crit", "public_history", tr("its incident log before this pairing does not match the "
                                                       "public seal it started with: that history was rewritten "
                                                       "({why})", why=printable(str(rep.get("why")))[:160]))
        elif pubh["checked_n"] >= int(pubh.get("total") or 0):
            pubh["complete"] = True
            last_seq = (rep.get("last") or {}).get("seq")
            if isinstance(last_seq, int) and any(isinstance(p, dict) and isinstance(p.get("seq"), int)
                                                 and p["seq"] > last_seq for p in pubh.get("points") or []):
                pubh.update(ok=False, why="the history ends before a checkpoint the Arx network relay already has")
                self.alert(a, "crit", "public_history", tr("its incident log before this pairing does not match the "
                                                           "public seal it started with: that history was rewritten "
                                                           "({why})", why=pubh["why"]))
            elif (a.get("chain") or {}).get("pk") and (rep.get("last") or {}).get("next") != a["chain"]["pk"]:
                pubh.update(ok=False, why="the last certificate it announced is not the last one of its history")
                self.alert(a, "crit", "public_history", tr("its incident log before this pairing does not match the "
                                                           "public seal it started with: that history was rewritten "
                                                           "({why})", why=pubh["why"]))
            else:
                self.event(a, tr("the incident log history before this pairing checks out: {n} certificates",
                                 n=pubh["checked_n"]))
        return {"skel_next": pubh["checked_n"]}

    # latido
    def beat(self, body: dict, ip: str | None = None) -> tuple[int, dict]:
        status, out = self._beat(body, ip)
        if isinstance(out, dict):
            out["caps"] = list(CAPS)   # T3: lo que sabe este testigo (el servidor pasa a kd2 cuando todos lo saben)
        return status, out

    def _netlog_check(self, a: dict, head) -> None:
        """0.1.3 (B69): la cabeza del registro público de la red de Arx que ve cada servidor. Dos servidores con otra
        cabeza en la misma entrada están viendo dos redes distintas."""
        n, h = (head.get("n"), head.get("head")) if isinstance(head, dict) else (None, None)
        if type(n) is not int or not 0 < n < 2**48 or not _hex(h, 64):
            return
        key = str(head.get("key"))[:16]   # la llave del relevo: con otra, el registro empieza de nuevo
        if not isinstance(a.get("netlog"), dict) or a.get("netlog_key") != key:
            a["netlog"], a["netlog_key"] = {}, key
        mine = a["netlog"]
        mine[str(n)] = h
        for old in sorted(mine, key=int)[:-NETLOG_KEEP]:
            del mine[old]
        for b in self.agents.values():
            other = (b.get("netlog") or {}).get(str(n)) if b is not a and b.get("netlog_key") == key else None
            if other and other != h:
                self.alert(a, "high", f"netlog|{n}", tr(
                    "this server and {other} see two different histories of the Arx network's public log (entry {n}): "
                    "someone may be showing one of them a different network. What they had applied does not change. "
                    "Compare arx network status on both and report it to ASL", other=printable(b.get("host") or "?"), n=n))
                return

    def _beat(self, body: dict, ip: str | None = None) -> tuple[int, dict]:
        aid = body.get("agent")
        with self.lock:
            a = self.agents.get(aid) if _hex(aid, 32) else None
            if a is None:
                return 404, {"ok": False, "error": "unknown agent"}
            p = consensus.unseal(body.get("sealed"), a["pub"])
            if p is None:
                self.alert(a, "high", "bad_signature", tr("a beat arrived with a signature that is not this "
                                                          "server's: someone is impersonating it"))
                self._save()
                return 403, {"ok": False, "error": "bad signature"}
            if p.get("agent") != aid or p.get("v") != 1 or p.get("type") != "beat":
                return 400, {"ok": False, "error": "bad beat"}
            if p.get("signer") == "gate":
                a["gate_signed"] = True   # 0.1.2 (gatesign): sus llaves las tiene su gate (lo de su CLI va sin sellar)
            # cada fuente su cuenta: el servicio, la CLI (arx witness test|pause) y el último latido de la parada
            source = p.get("source") if p.get("source") in ("service", "cli", "stop") else "service"
            key = "hseq" if source == "service" else f"hseq_{source}"
            now = self.now()
            how, seen = self._life(a, p, now) if source != "cli" else ("", [])
            hseq = p.get("hseq")
            if not isinstance(hseq, int) or hseq <= int(a.get(key) or 0) and how != "ok":
                # con el reto vigente contestado, el latido es de ahora aunque su cuenta venga de una copia anterior
                if how == "again":
                    self._life_say(a, seen, True, False)
                else:
                    self.alert(a, "med", "replay", tr("a repeated or old beat arrived (replayed?)"))
                self._save()
                return 409, {"ok": False, "error": "old beat", **({"life": self._life_out(a, p)} if how else {})}
            a[key] = hseq
            was_silent = a.get("status") == "silent"
            gone_for = now - float(a.get("last_rx") or now)
            a["last_rx"] = now
            if source == "cli":
                # otro proceso (otro pid y otro arranque): de él solo cuentan la pausa y el registro que trae
                notes = self._pause(a, p, now)
                status, out = self._entries(a, p, now)
                a.setdefault("last", {})["pause"] = p.get("pause")
                self._save()
                out["notes"] = notes
                return status, out
            a["net"] = _net_of(ip) or a.get("net")
            crits, planned = self._crits, (a.get("expect") or {}).get("why") != "unplanned"
            notes = self._transitions(a, p, now, was_silent, gone_for, how == "ok")
            status, out = self._entries(a, p, now)
            self._life_say(a, seen, planned, self._crits > crits)
            out["life"] = self._life_out(a, p)
            if p.get("skel") is not None:
                out.update(self._skeleton_page(a, p.get("skel")) or {})
            if isinstance(p.get("audit"), dict) and status == 200:
                from arx.modules import coldaudit   # 0.1.3 (A19): su referencia y sus vistas para auditar el disco
                try:
                    out["audit"] = coldaudit.on_beat(self.base, a["id"], p["audit"], now)
                except (OSError, config.LockTimeout) as e:
                    print(f"witness audit: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)
            self._gate_transition(a, p)
            self._netlog_check(a, p.get("netlog"))
            a["last"] = self._keep_gate(a, p, {k: p.get(k) for k in (
                "boot_id", "pid", "started", "state", "why", "version", "enforce", "sensors", "watch", "guard", "pause",
                "at", "chain", "uptime_s", "unsealed_waiting", "gate")})
            if isinstance(p.get("interval"), int):
                a["interval"] = max(15, min(600, p["interval"]))
            if (decl := outscan.clean_declared(p.get("ports"))) is not None:
                a["ports"], a["ports_at"], a["addr"] = decl, now, ip
                st = a.setdefault("outscan", {})
                if "next" not in st:
                    lo, hi = SCAN_FIRST_S
                    st["next"] = now + lo + secrets.randbelow(hi - lo)
                if outscan.routed(ip, decl):
                    on, look = a["id"] in nat_ok(self.base), st.get("look") or {}
                    out["outscan"] = {"nat": True, "on": on, **({"look": int(look["at"]), "ago": round(now - look["at"], 1),
                                                                "ports": look["ports"]} if on and look else {})}
            if self.console is not None and a.get("console") and status == 200:
                self._console_in(a, p, now)
                acts = self._console_out(a, now)
                if acts:
                    out["actions"] = acts
                if (soon := self.soon_hint()):
                    out["soon"] = soon
            self._save()
            out["notes"] = notes
            return status, out

    # la llave de vida (0.1.3 · A04, A31): lo que juzga es de life.py, igual que en el relevo
    def _life(self, a: dict, p: dict, now: float) -> tuple[str, list[dict]]:
        """(«ok», «again», «late» o, sin marca, «»; lo que se ve con ella). La primera vez el testigo solo da su nombre y su
        reto; un Arx anterior a la 0.1.3 no la trae nunca y se juzga como hasta ahora."""
        box = a.setdefault("life", {"to": secrets.token_hex(16)})
        rec = box.get("rec")
        m = life.open_mark(p.get("life"), p.get("lsig"), box["to"])
        how, evs = "", []
        if m is not None:
            rec, evs, how = life.judge(rec, m, int(now), secrets.token_hex(16))
            life.note(rec, evs)
            box["rec"] = rec
        if how == "ok" or not rec:
            box.pop("miss", None)
        elif p.get("state") != "stopped" and now - box.setdefault("miss", now) > LIFE_LOST_S:
            if (rec.get("bye") or rec.get("away") or {}).get("why") in ("package", "remove"):
                box.pop("rec", None)              # otra versión de Arx, anunciada: empieza de nuevo
                box.pop("miss", None)
            else:
                self.alert(a, "med", "no_life", tr("its beats no longer carry the key that only exists in the memory of "
                                                   "its Arx: another version is running there, or something else is "
                                                   "beating for it"), throttle=86400)
        return how, evs

    def _life_say(self, a: dict, evs: list[dict], planned: bool, told: bool) -> None:
        """Lo visto, en los avisos. Lo que este testigo ya dijo por otro camino (la parada sin plan, el registro que
        retrocede o que empieza de nuevo) queda anotado sin otro aviso."""
        for e in evs:
            sev = e["sev"]
            if e["t"] == "relog" or (e["t"] == "killed" and not planned) or (e["t"] == "back" and told):
                sev = "info"
            self.alert(a, sev, None, life.said(e))

    @staticmethod
    def _life_out(a: dict, p: dict) -> dict:
        box = a["life"]
        rec, ask = box.get("rec") or {}, p.get("life_ask") if isinstance(p.get("life_ask"), dict) else {}
        ack = ask.get("ack") if type(ask.get("ack")) is int else 0
        return {"to": box["to"], "nonce": rec.get("nonce") or "", "n": rec.get("n", -1), "last": int(rec.get("evn") or 0),
                "saw": [e for e in rec.get("ev") or [] if e["i"] > ack and e["t"] != "first"]}

    # consola (W10)
    def _console_in(self, a: dict, p: dict, now: float) -> None:
        """El resumen y los resultados que trae el latido (ya verificado). Son datos del host: acotados aquí y
        pintados como texto en la pantalla."""
        summ = p.get("console")
        if isinstance(summ, dict) and len(json.dumps(summ)) <= CONSOLE_SUMMARY_MAX:
            a["console_state"] = {**summ, "rx": now}
        res = p.get("console_results")
        if isinstance(res, list):
            box = a.setdefault("console_results", [])
            for r in res[:20]:
                if isinstance(r, dict) and _hex(r.get("id"), 16):
                    box.append({"id": r["id"], "ok": bool(r.get("ok")), "msg": printable(str(r.get("msg") or ""))[:400],
                                "at": _iso(now)})
            del box[:-CONSOLE_RESULTS_MAX]

    def _console_out(self, a: dict, now: float) -> list[dict]:
        """Lo que la persona pidió para ese host y aún no recogió (se entrega una vez; caduca a los 10 min)."""
        queue = [q for q in a.get("console_queue") or [] if now - float(q.get("t") or 0) < CONSOLE_ACTION_TTL_S]
        a["console_queue"] = []
        return [{k: q[k] for k in ("id", "action", "ref", "code", "person", "not_mine") if k in q} for q in queue]

    def screen_seen(self) -> None:
        """La pantalla de la consola se está usando (una petición con sesión)."""
        self._screen_at = self.now()

    def soon_hint(self) -> int | None:
        """Lab de la consola (0.1.2): un código tecleado en la pantalla («Confirmar», o deshacer sin cuentas) lo
        comprueba el servidor al recoger la acción, en su latido siguiente; con 60 s por defecto (a veces dos latidos)
        ya había caducado. Mientras alguien mira la pantalla, se le pide al servidor que vuelva a los SOON_S."""
        return SOON_S if self.now() - self._screen_at < SCREEN_ACTIVE_S else None

    def queue_action(self, aid: str, action: str, ref: str, code: str, person: str | None = None,
                     not_mine: bool = False) -> tuple[bool, str]:
        """Desde la pantalla: una acción para un host. La consola no la valida más que en forma: quien decide es el
        host, con su propio código TOTP. 0.1.3 (F5): con la persona que la pidió (su passkey), que el host decide con la
        cuenta ligada a «console:<persona>»."""
        with self.lock:
            a = self.agents.get(aid) if _hex(aid, 32) else None
            if a is None or not a.get("console"):
                return False, "unknown server"
            if not (a.get("console_state") or {}).get("actions"):
                return False, "actions are off on that server"
            q = a.setdefault("console_queue", [])
            if len(q) >= CONSOLE_QUEUE_MAX:
                return False, "too many queued actions"
            qid = secrets.token_hex(8)
            q.append({"id": qid, "action": action, "ref": ref, "code": code, "t": self.now(),
                      **({"person": person} if person else {}), **({"not_mine": True} if not_mine else {})})
            self._save()
            return True, qid

    @staticmethod
    def _keep_gate(a: dict, p: dict, last: dict) -> dict:
        """Verificación S-N5: un latido sin gate (el de arranque, antes de la 0.1.2) no borra el último que se vio."""
        if not isinstance(last.get("gate"), dict) and isinstance((a.get("last") or {}).get("gate"), dict):
            last["gate"] = a["last"]["gate"]
        return last

    def _gate_transition(self, a: dict, p: dict) -> None:
        """0.1.2 (S3): el gate de ese servidor volvió de un reinicio con OTRAS cuentas. En el servidor lo avisa el
        guardián; aquí queda además lo que se vio antes, y eso no lo borra nadie.
        Verificación S-N9/O-N8: también si vuelve dando por buena otra configuración, otro modo u otra pausa (escritos
        con él parado), o con su verificador hacia atrás (contadores de códigos o de llaves que bajan, la marca de
        que el servidor se gobierna con cuentas quitada)."""
        old, new = (a.get("last") or {}).get("gate"), p.get("gate")
        self._runs_transition(a, old, new)
        if not (isinstance(old, dict) and isinstance(new, dict)):
            return
        pending = a.get("gate_pending")
        if isinstance(pending, dict) and _checked(new) and new.get("started") == old.get("started"):
            # el gate que volvió sin poder comprobar su estado ya lo comprobó: se juzga frente a lo de antes de reiniciarse
            a.pop("gate_pending", None)
            self._auth_transition(a, pending.get("auth") or {}, new.get("auth") or {})
        if not (old.get("started") and new.get("started") and old.get("started") != new.get("started")):
            return
        if old.get("accounts") != new.get("accounts"):
            self.alert(a, "crit", None, tr("its gate was restarted and came back with different Arx accounts: someone "
                                           "with root may have given themselves an account"))
            return
        if _auth_went_back(old.get("auth"), new.get("auth")):
            self.alert(a, "crit", None, tr("its gate was restarted and came back with its record of used codes set back "
                                           "(or without the mark that the server is governed by Arx accounts): someone "
                                           "with root edited it while the gate was stopped"))
        if _checked(new):
            a.pop("gate_pending", None)
            self._auth_transition(a, old.get("auth") or {}, new.get("auth") or {})
        else:
            a["gate_pending"] = {"auth": old.get("auth") if isinstance(old.get("auth"), dict) else {}}
        if old.get("files") and new.get("files") and old.get("files") != new.get("files"):
            self.alert(a, "high", None, tr("its gate was restarted and now trusts a different configuration, mode or "
                                           "pause than before: they may have been written while it was stopped"))

    def _runs_transition(self, a: dict, old, new) -> None:
        """Los programas del núcleo de ese servidor: si dejaron de contestar a su gate, o si lo hicieron entre dos latidos
        (el mismo gate cuenta más veces). Un Arx que no lo manda, nada."""
        was, now = (g.get("runs") if isinstance(g, dict) and isinstance(g.get("runs"), dict) else {} for g in (old, new))
        if now.get("ok") is False:
            if was.get("ok") is not False:
                self.alert(a, "crit", None, tr("its gate says that Arx's kernel programs do not answer: they do not decide "
                                               "anything until they do"))
        elif isinstance(now.get("gaps"), int) and isinstance(was.get("gaps"), int) and now["gaps"] > was["gaps"] and \
                was.get("ok") is not False and old.get("started") == new.get("started"):
            self.alert(a, "crit", None, tr("its gate says that Arx's kernel programs did not answer for a while since the "
                                           "last beat; now they do"))

    def _auth_transition(self, a: dict, oa, na) -> None:
        """Lo sellado del gate de antes de reiniciarse frente a cómo encontró su estado el de ahora."""
        if isinstance(oa, dict) and isinstance(na, dict):
            if oa.get("sealed") and na.get("missing"):
                self.alert(a, "crit", None, tr("its gate was restarted without the sealed state it had: someone with "
                                               "root may have deleted it while the gate was stopped"))
            elif oa.get("tpm") is True and na.get("tpm") is False and na.get("state") != "key_lost":
                self.alert(a, "crit", None, tr("its gate was restarted and its state no longer carries the TPM seal: "
                                               "someone with root may have rewritten it while the gate was stopped"))
            elif oa.get("sealed") and na.get("sealed_start") and oa.get("sealed") != na.get("sealed_start"):
                self.alert(a, "high", None, tr("its gate was restarted and found a sealed record different from the one "
                                               "it had: it may have been changed while the gate was stopped"))

    def _transitions(self, a: dict, p: dict, now: float, was_silent: bool, gone_for: float,
                     lived: bool = False) -> list[str]:
        """`lived`: el latido trae una marca de vida que vale; por qué es otro proceso lo dice ella (_life_say)."""
        last = a.get("last") or {}
        state, why = p.get("state"), str(p.get("why") or "")
        expect = a.get("expect") or {}
        notes = []
        t = p.get("t")
        if isinstance(t, (int, float)) and abs(t - now) > SKEW_S:
            self.alert(a, "low", "skew", tr("its clock is off by {s} s", s=int(t - now)), throttle=86400)
        if was_silent:
            self.alert(a, "med", None, tr("back after {m} without beats", m=_mins(gone_for)))
            a["alerted"].pop("silent", None)
        a.pop("quiet", None)
        if p.get("boot_id") and last.get("boot_id") and p["boot_id"] != last["boot_id"]:
            if expect.get("why") == "shutdown":
                self.event(a, tr("the host rebooted and Arx is back"))
            elif not lived:
                self.alert(a, "med", None, tr("the host rebooted without notice (a crash, power loss or a "
                                              "forced reboot)"))
        elif (p.get("pid"), p.get("started")) != (last.get("pid"), last.get("started")) and last.get("pid") \
                and not lived and state in ("starting", "running") and last.get("state") != "stopped" \
                and expect.get("why") not in ("restart", "pause"):
            self.alert(a, "med", None, tr("Arx restarted without reporting a stop (killed?)"))
        if state == "stopped" and last.get("state") == "stopped" \
                and (last.get("pid"), last.get("started"), str(last.get("why") or "")) == (p.get("pid"), p.get("started"), why):
            return notes  # la misma parada en otro lote (el último latido envía lo que quede del registro)
        if state == "stopped" and p.get("signer") == "gate" and p.get("vouched") is not True and why != "uninstall":
            # 0.1.2 (gatesign): su gate no avala el motivo (no ve ese apagado, ese reinicio, esa actualización o esa
            # pausa): una parada sin plan
            a["status"] = "stopped"
            a["expect"] = {"why": "unplanned", "until": now + RESTART_GRACE_S}
            a["alerted"]["silent"] = now
            self.alert(a, "crit", None, tr("Arx STOPPED saying «{why}», but its gate does not vouch for that reason. If "
                                           "it wasn't you, someone may be blinding it.", why=printable(why or "?")[:60]))
            return notes
        if state == "stopped":
            a["status"] = "stopped"
            if why == "restart":
                a["expect"] = {"why": "restart", "until": now + RESTART_GRACE_S}
                self.event(a, tr("Arx is restarting"))
            elif why == "upgrade":
                a["expect"] = {"why": "restart", "until": now + UPGRADE_GRACE_S}
                self.event(a, tr("Arx is being upgraded"))
            elif why == "memory":
                # el guardián se reinició solo por su memoria (su ExecStopPost lo comprobó con el gate): vuelve en
                # segundos; si no vuelve en el plazo, el silencio se avisa como siempre
                a["expect"] = {"why": "restart", "until": now + RESTART_GRACE_S}
                self.alert(a, "med", None, tr("Arx restarted itself because of its memory: it should be back in seconds"))
            elif why == "shutdown":
                a["expect"] = {"why": "shutdown", "until": now + REBOOT_GRACE_S, "since": now}
                self.event(a, tr("the host is shutting down or rebooting"))
            elif why == "pause" and isinstance(p.get("pause"), dict):
                a["expect"] = {"why": "pause", "until": _pause_until(p["pause"], now) + PAUSE_GRACE_S}
                self.event(a, tr("Arx stopped during the declared pause"))
            elif why == "uninstall":
                a["status"] = "uninstalled"
                rem = p.get("removed") if isinstance(p.get("removed"), dict) else None
                if rem is not None and p.get("signer") == "gate":
                    # 0.1.2 (gatesign): el gate de ese servidor firmó que se quita con permiso (o, sin cuentas, que lo
                    # quita root con su paquete)
                    a["removed"] = {"permit": True, "who": printable(str(rem.get("who") or ""))[:32] or None,
                                    "used_at": rem.get("used_at"), "boot_id": rem.get("boot_id"), "at": _iso(now)}
                    if rem.get("who"):
                        self.alert(a, "med", None, tr("Arx was uninstalled with the permit of {who}.",
                                                      who=printable(str(rem.get("who")))[:32]))
                    else:
                        self.alert(a, "med", None, tr("Arx was uninstalled. If it wasn't you, someone with root on "
                                                      "that server is removing its defense."))
                elif p.get("signer") == "gate":
                    # su gate firma los latidos y no dio ese permiso: una retirada sin permiso
                    a["removed"] = {"permit": False, "at": _iso(now)}
                    self.alert(a, "crit", None, tr("Arx was UNINSTALLED without a permit: its gate did not vouch for "
                                                   "the removal. Someone with root may be removing its defense."))
                else:
                    self.alert(a, "med", None, tr("Arx was uninstalled. If it wasn't you, someone with root on that "
                                                  "server is removing its defense."))
            elif why == "witness_removed":
                a["status"] = "removed"
                self.alert(a, "med", None, tr("it stopped using this witness (arx witness remove)"))
            else:
                a["expect"] = {"why": "unplanned", "until": now + RESTART_GRACE_S}
                a["alerted"]["silent"] = now  # ya avisado: el silencio que sigue no se repite enseguida
                self.alert(a, "crit", None, tr("Arx STOPPED and it was not a restart, a shutdown or your pause "
                                               "({why}). If it wasn't you, someone may be blinding it.",
                                               why=printable(why or "?")[:120]))
            return notes
        a["status"] = "ok"
        # vuelve a latir: el próximo silencio se avisa aunque haga menos de una hora del anterior aviso de parada
        a.setdefault("alerted", {}).pop("silent", None)
        if expect and state in ("starting", "running"):
            if expect.get("why") == "unplanned":
                self.alert(a, "med", None, tr("Arx is running again after the stop"))
            a.pop("expect", None)
        g = p.get("guard") or {}
        if g.get("stalled"):
            ls = g.get("last_sweep")
            ago = _mins(now - ls) if isinstance(ls, (int, float)) else "?"
            self.alert(a, "crit", "stalled", tr("Arx's guard has not swept for {ago}: hung or frozen, although "
                                                "the process answers", ago=ago))
        elif a["alerted"].pop("stalled", None):
            self.alert(a, "med", None, tr("the guard is sweeping again"))
        old_s, new_s = last.get("sensors") or {}, p.get("sensors") or {}
        for name, on in (old_s.items() if isinstance(old_s, dict) and isinstance(new_s, dict) else []):
            if on and new_s.get(name) is False:
                self.alert(a, "high", f"sensor:{name}", tr("it lost its {s} sensor", s=printable(name)[:40]))
        if last.get("enforce") is True and p.get("enforce") is False:
            self.alert(a, "med", None, tr("Arx went to observe-only (it no longer acts on its own)"))
        old_w, new_w = (last.get("watch") or {}).get("process"), (p.get("watch") or {}).get("process")
        if old_w == "netlink" and new_w not in ("netlink", None):
            self.alert(a, "high", "watch:process", tr("the real-time process watch is gone ({m})",
                                                      m=printable(new_w)[:40]))
        if last.get("version") and p.get("version") and p["version"] != last["version"]:
            self.event(a, tr("Arx updated: {a} → {b}", a=printable(last["version"])[:30], b=printable(p["version"])[:30]))
        return notes + self._pause(a, p, now)

    def _pause(self, a: dict, p: dict, now: float) -> list[str]:
        pause, old_pause = p.get("pause"), (a.get("last") or {}).get("pause")
        if isinstance(pause, dict) and (not isinstance(old_pause, dict) or pause.get("since") != old_pause.get("since")):
            until = _pause_until(pause, now)
            self.alert(a, "med", f"pause:{pause.get('since')}",
                       tr("pause declared until {until} ({reason}). If it wasn't you, someone with root on that server "
                          "may be preparing to stop Arx.", until=_iso(until)[:16].replace("T", " "),
                          reason=printable(pause.get("reason") or "—")[:120]), throttle=86400)
        return []

    def _entries(self, a: dict, p: dict, now: float) -> tuple[int, dict]:
        """Las líneas nuevas del registro: se verifican desde el ancla y se guardan."""
        chain = a.setdefault("chain", {})
        prior = (chain.get("id"), chain.get("seq"))
        lines = p.get("entries") or []
        if not isinstance(lines, list) or len(lines) > MAX_ENTRIES or not all(isinstance(x, str) for x in lines):
            return 400, {"ok": False, "error": "bad entries"}
        anc = p.get("anchor")
        if isinstance(anc, dict) and _hex(anc.get("id"), 32) and anc.get("id") != chain.get("id") \
                and isinstance(anc.get("ep"), int) and _hex(anc.get("key"), 64):
            if chain.get("id"):
                self.alert(a, "crit", f"restart:{anc['id']}", tr("its incident log chain STARTED OVER (state or key "
                                                                  "deleted): what came before can no longer be "
                                                                  "continued. The witness keeps its copy."))
            chain = a["chain"] = {"id": anc["id"], "seq": -1, "head": logchain.genesis_prev(anc["id"]),
                                  "ep": None, "key": anc["key"], "key_ep": anc["ep"],
                                  "anchor": dict(anc), "restarted": _iso(now)}
        elif isinstance(anc, dict) and anc.get("rekey") is True and anc.get("id") == chain.get("id") \
                and isinstance(anc.get("ep"), int) and _hex(anc.get("key"), 64) \
                and anc["ep"] > int(chain.get("key_ep", chain.get("ep") or 0) or 0):
            # 0.1.2 (gatesign): su llave del registro se sustituyó (log_rekey); la nueva llega en el latido firmado, por
            # el canal fijado: desde su época se sigue con ella (lo de antes, con la de antes)
            nxt = chain.setdefault("next_keys", {})
            nxt[str(anc["ep"])] = anc["key"]
            hist = chain.setdefault("rekeys", [])
            if not any(r.get("ep") == anc["ep"] for r in hist if isinstance(r, dict)):
                hist.append({"ep": anc["ep"], "key": anc["key"], "at": _iso(now)})
                self.event(a, tr("its incident log key was replaced from epoch {ep} on (by its gate)", ep=anc["ep"]))
        if not chain.get("id"):
            return 200, {"ok": True, "ack": {}}
        self._line_keys(chain, p.get("fs"))
        keys = {}
        if _hex(chain.get("key"), 64):
            keys[int(chain.get("key_ep", chain.get("ep") or 0) or 0)] = bytes.fromhex(chain["key"])
        for e, k in (chain.get("next_keys") or {}).items():
            if str(e).isdigit() and _hex(k, 64):
                keys.setdefault(int(e), bytes.fromhex(k))
        fs = chain.get("fs") or {}
        v = logchain.Verifier(keys, keys_for=chain["id"], chain_id=chain["id"], seq=chain.get("seq"),
                              head=chain.get("head"), fs=logchain.anchor_front(fs), fs_state=chain.get("judge"),
                              keep_state=chain.get("keeper"))
        for t, front in (chain.get("fs_later") or {}).items():
            if (got := logchain.anchor_front({"tid": t, "front": front})) is not None:
                v.judge.later[t] = got[1]
        v.ep = chain.get("ep")
        # revisión C1/C4: los certificados que llegan, con la pública que toca, y la cadena `keep` de lo recibido
        v.pk = chain.get("pk") if _hex(chain.get("pk"), 64) else None
        v.first_pk = chain.get("pk0")
        v.keep = chain.get("keep") if _hex(chain.get("keep"), 64) else None
        gap_alert = self._resync(a, v, chain, p, lines)
        accepted: list[str] = []
        group: list[str] = []
        gap = None
        for text in lines:
            raw = text.encode("utf-8", "surrogatepass")
            cid, seq = _seq(raw)
            group.append(text)
            if seq is None:
                continue
            if cid not in (None, chain["id"]) and not _is_genesis(raw):
                group = []
                continue
            if seq <= int(chain.get("seq") if chain.get("seq") is not None else -1) and not _is_genesis(raw):
                group = []          # ya lo tiene (un reenvío)
                continue
            if v.seq is not None and seq > v.seq + 1 and not p.get("gap_ok") and not _is_genesis(raw):
                gap = v.seq + 1
                break
            for g in group:
                v.feed(g.encode("utf-8", "surrogatepass"), a.get("copy_lines", 0) + len(accepted) + 1)
                accepted.append(g)
            group = []
        if gap is not None and not accepted:
            return 409, {"ok": False, "want_from": gap, "ack": {"id": chain["id"], "seq": chain.get("seq")}}
        if accepted:
            config.append_line(self._copy_path(a["id"]), "\n".join(accepted).encode("utf-8", "surrogatepass"), sync=True)
            a["copy_lines"] = a.get("copy_lines", 0) + len(accepted)
            chain["seq"], chain["head"], chain["ep"] = v.seq, v.head, v.ep
            if v.pk is not None:
                chain["pk"] = v.pk
            if v.keep is not None:
                chain["keep"] = v.keep
            chain["judge"], chain["keeper"] = v.judge.state(), v.keeper.state()
            if v.judge.front is not None:   # la frontera avanza aquí también: lo ya comprobado no se puede rehacer con ella
                chain["fs"] = {"tid": v.judge.want_tid, "front": v.judge.front.dumps()}
            if chain.get("fs_later"):
                chain["fs_later"] = {t: f.dumps() for t, f in v.judge.later.items()}
            for g in accepted:   # revisión C4: una compactación que dice qué conservó, contra la copia de aquí
                if '"log_compacted"' in g:
                    self._check_compacted(a, g)
            if not v.problems:
                for g in accepted:
                    self._maybe_rootkit(a, g)
                    self._audit_line(a, g, now)
            for g in accepted:   # R-N1: lo que el servidor dice que borró su retención, contra la copia de aquí
                if '"log_rotated"' in g and '"removed_seq"' in g:
                    self._check_removed(a, g, now)
            if v.kkey is not None:    # la llave avanza también aquí, por la misma cadena: el testigo guarda la de ahora
                chain["key"], chain["key_ep"] = v.kkey.hex(), v.kep
                if chain.get("next_keys"):   # gatesign: las nuevas ya alcanzadas no hacen falta más
                    chain["next_keys"] = {e: k for e, k in chain["next_keys"].items()
                                          if str(e).isdigit() and int(e) > v.kep}
            for prob in v.problems[:3]:
                self.alert(a, "crit", f"chain:{prob.get('seq')}", tr("its incident log does not add up at line "
                                                                     "{seq}: {what}", seq=prob.get("seq"),
                                                                     what=printable(prob["what"])[:200]))
            for t in v.tampers[:3]:
                self.alert(a, "crit", f"tamper:{t.get('seq')}", tr("Arx noted on that server: {what}",
                                                                   what=printable(t.get("detail") or "?")[:200]))
        head = p.get("chain") or {}
        # atrás respecto a lo que el testigo ya tenía ANTES de este latido (lo que llega en él siempre va por delante)
        if head.get("id") == prior[0] and isinstance(head.get("seq"), int) \
                and isinstance(prior[1], int) and head["seq"] < prior[1]:
            self.alert(a, "crit", f"rollback:{head['seq']}", tr("its incident log went BACK: it says {a} lines, the "
                                                               "witness already has {b}", a=head["seq"] + 1,
                                                               b=prior[1] + 1))
        if gap_alert is not None and accepted:
            self.alert(a, "crit", f"gap:{gap_alert[0]}-{gap_alert[1]}",
                       tr("lines missing: {a}-{b} of its incident log never reached the witness (the server says they "
                          "are gone: skipped or removed before they were sent); the witness checks the chain again "
                          "from line {c}", a=gap_alert[0], b=gap_alert[1], c=gap_alert[1] + 1))
        ack = {"id": chain["id"], "seq": chain.get("seq"), "key_ep": chain.get("key_ep", chain.get("ep"))}
        reks = [r.get("ep") for r in chain.get("rekeys") or [] if isinstance(r, dict) and isinstance(r.get("ep"), int)]
        if reks:
            ack["rekey_ep"] = max(reks)   # gatesign: la última llave sustituida que tiene este testigo
        if chain.get("fs_last"):
            ack["fs"] = chain["fs_last"]   # fsseal: el último árbol del que tiene la frontera
        if gap is not None:
            return 409, {"ok": False, "want_from": gap, "ack": ack}
        return 200, {"ok": True, "ack": ack}

    @staticmethod
    def _line_keys(chain: dict, fs) -> None:
        """0.1.3 (fsseal): la frontera de los sellos por línea, que llega en el latido firmado. La de un árbol que ya
        se tiene no se cambia; la de otro espera a la línea que lo empieza (Judge.later), que solo vale tras una llave
        nueva del registro. `mark`, la línea que lo empezó: si el testigo ya la tiene, el árbol es el de ahora."""
        if not isinstance(fs, dict) or fs.get("id") != chain["id"] or type(fs.get("mark")) is not int or \
                fs["mark"] < 0 or logchain.anchor_front(fs) is None:
            return
        tid, later = fs["tid"], chain.setdefault("fs_later", {})
        if tid in later or tid == (chain.get("fs") or {}).get("tid"):
            return
        judge = chain.get("judge") or {}
        begun = fs["mark"] <= int(chain["seq"] if chain.get("seq") is not None else -1)
        if begun and judge.get("tid") in (None, tid):
            chain["fs"] = {"tid": tid, "front": fs["front"]}
            chain["judge"] = {**judge, "tid": tid, "began": False}
        elif len(later) < 4:
            later[tid] = fs["front"]
        else:
            return
        chain["fs_last"] = tid
        chain.setdefault("fs_from", []).append({"tid": tid, "front": fs["front"], "seq": chain.get("seq")})

    @staticmethod
    def _resync(a: dict, v, chain: dict, p: dict, lines: list) -> tuple[int, int] | None:
        """Verificación final N1: un hueco declarado (gap_ok) con su `resync` (seq y cabeza de la última línea omitida,
        pasos de la llave entre medias). Solo si cuadra con la primera línea que llega (su seq y su `prev`); el
        Verifier sigue desde ahí con esos pasos y los sellos siguientes dicen si eran verdad. Devuelve el hueco."""
        rs = p.get("resync") if p.get("gap_ok") else None
        if not isinstance(rs, dict) or not isinstance(rs.get("seq"), int) or not _hex(rs.get("head"), 64):
            return None
        first = None
        for text in lines:
            c = (logchain.parse(text.encode("utf-8", "surrogatepass")) or {}).get(logchain.FIELD)
            if isinstance(c, dict) and isinstance(c.get("seq"), int):
                first = c
                break
        have = chain.get("seq") if isinstance(chain.get("seq"), int) else -1
        if first is None or first["seq"] != rs["seq"] + 1 or first.get("prev") != rs["head"] or rs["seq"] <= have:
            return None
        steps = []
        for st in (rs.get("steps") or [])[:logchain.RESYNC_STEPS_MAX]:
            if isinstance(st, list) and len(st) == 3 and isinstance(st[0], int) and isinstance(st[1], int) \
                    and st[0] < st[1] and _hex(st[2], 64):
                steps.append(st)
        v.key_steps = steps
        v.seq, v.head = rs["seq"], rs["head"]
        v.judge.skip()
        v.keeper.skip()
        return have + 1, rs["seq"]

    def _check_compacted(self, a: dict, text: str) -> None:
        """Revisión C4: el servidor dice que compactó un fichero (seq de/hasta y el sha256 de lo que quedó). El testigo
        aplica la misma regla (logchain._keep_line) a su copia de esas líneas y lo compara: una «compactación» que quitó
        algo grave no casa. Solo si la copia tiene todo el tramo (emparejado antes)."""
        obj = logchain.parse(text.encode("utf-8", "surrogatepass")) or {}
        lo, hi, want = obj.get("seq_from"), obj.get("seq_to"), obj.get("kept_sha256")
        if not isinstance(lo, int) or not isinstance(hi, int) or not _hex(want, 64) or hi < lo:
            return
        try:
            kept, seen, first, inside = [], set(), True, False
            for raw, _off in _lines_from(self._copy_path(a["id"])):
                _cid, seq = _seq(raw)
                if seq is not None:
                    if seq > hi:
                        break
                    inside = lo <= seq <= hi
                    if not inside or seq in seen:
                        continue
                    seen.add(seq)
                elif not inside:
                    continue
                if logchain._keep_line(raw, first):
                    kept.append(raw)
                first = False
        except OSError:
            return
        if len(seen) != hi - lo + 1:
            return   # la copia no tiene todo el tramo: no se puede juzgar desde aquí
        got = hashlib.sha256(b"".join(x + b"\n" for x in kept)).hexdigest()
        if got != want:
            self.alert(a, "crit", f"compacted:{lo}-{hi}", tr("its incident log says it compacted lines {a}-{b}, but "
                                                             "what it kept is not what the rule keeps from the copy "
                                                             "here: something serious was removed", a=lo, b=hi))

    def _check_removed(self, a: dict, text: str, now: float) -> None:
        """Revisión R-N1: en el servidor, un borrado de root con la llave de ahora y la retención no se distinguen. El
        testigo sí: tiene las líneas. Coteja el rango que dice el `log_rotated` (cuántas, su sha256, la cabeza de la
        última) con su copia, y avisa también si lo borrado era reciente (alguien llenando el registro)."""
        obj = logchain.parse(text.encode("utf-8", "surrogatepass")) or {}
        rng = obj.get("removed_seq")
        if not (isinstance(rng, list) and len(rng) == 2 and all(isinstance(x, int) for x in rng)):
            return
        lo, hi = rng
        chain_id = obj.get("removed_chain")
        want_n = obj.get("removed_lines")
        # L3-7 (y lo que vio la revisión): de un fichero compactado solo quedó lo que la regla conserva; la copia de
        # aquí tiene todo, así que en esos tramos se cuenta y se resume solo lo que esa misma regla conserva
        packed = [r for r in obj.get("removed_compacted") or [] if isinstance(r, list) and len(r) == 2
                  and all(isinstance(x, int) for x in r)]
        # la copia, por tramos de cadena: un génesis (`id`) abre uno nuevo; una continuación (`cont`, primera línea de
        # cada fichero apartado) pone nombre al tramo sin nombre del principio (lo de antes de la primera rotación)
        # sin releer la copia entera cada vez: la retención borra en orden, así que se sigue desde donde acabó el
        # rango anterior de la misma cadena
        resume = a.get("removed_scan") if isinstance(a.get("removed_scan"), dict) else {}
        start = int(resume.get("off") or 0) if resume.get("chain") == chain_id else 0
        segs: list[dict] = [{"id": chain_id if start else None, "h": hashlib.sha256(), "n": 0, "head": None,
                             "young": 0}]
        end_off = None
        try:
            for raw, after in _lines_from(self._copy_path(a["id"]), start):
                line = logchain.parse(raw) or {}
                chain = line.get(logchain.FIELD)
                if not isinstance(chain, dict):
                    continue
                cont = chain.get("cont") if isinstance(chain.get("cont"), dict) else {}
                if chain.get("id"):
                    segs.append({"id": chain["id"], "h": hashlib.sha256(), "n": 0, "head": None, "young": 0})
                elif cont.get("id") and segs[-1]["id"] is None:
                    segs[-1]["id"] = cont["id"]
                elif cont.get("id") and cont["id"] != segs[-1]["id"]:
                    segs.append({"id": cont["id"], "h": hashlib.sha256(), "n": 0, "head": None, "young": 0})
                seq = chain.get("seq")
                if isinstance(seq, int) and seq > hi and segs[-1]["n"] and segs[-1]["id"] in (chain_id, None):
                    break   # pasado el rango en su tramo: lo de después no hace falta leerlo
                if not isinstance(seq, int) or not lo <= seq <= hi:
                    continue
                if any(a0 <= seq <= b0 for a0, b0 in packed) and not logchain.keeps(line):
                    continue
                g = segs[-1]
                g["h"].update(raw + b"\n")
                g["n"] += 1
                if seq == hi:
                    g["head"] = logchain.head_of(line)
                    end_off = after
                try:
                    at = datetime.fromisoformat(str(line.get("at"))).timestamp()
                    g["young"] += now - at < 30 * 86400
                except (TypeError, ValueError):
                    pass
        except OSError:
            return
        mine = [g for g in segs if g["id"] == chain_id and g["n"]] or [g for g in segs[:1] if g["n"]]
        if not mine:
            return   # nada de ese rango llegó aquí (emparejado después): no hay con qué cotejar
        g = mine[-1]
        h, n, last_head, young = g["h"], g["n"], g["head"], g["young"]
        if end_off is not None:
            a["removed_scan"] = {"chain": chain_id, "off": end_off}
        if n and n == want_n and h.hexdigest() != obj.get("removed_sha256"):
            self.alert(a, "crit", f"removed:{lo}-{hi}", tr("the history it says its retention removed (lines {a}-{b}) "
                                                            "is NOT what the witness received: it was changed before "
                                                            "being removed. The witness keeps the original.", a=lo, b=hi))
        elif last_head is not None and obj.get("removed_last_head") and last_head != obj["removed_last_head"]:
            self.alert(a, "crit", f"removed:{lo}-{hi}", tr("the last line it says its retention removed (line {b}) is "
                                                            "NOT the one the witness received. The witness keeps the "
                                                            "original.", b=hi))
        if young:   # como en el servidor (log_flooded): medio, y una vez por hora aunque la retención siga
            self.alert(a, "med", "removed-young", tr("its log retention removed {n} line(s) less than 30 "
                                                                  "days old (lines {a}-{b}): something may be filling "
                                                                  "its log to push evidence out. The witness keeps "
                                                                  "them.", n=young, a=lo, b=hi))

    # silencio
    def check_silence(self) -> int:
        now = self.now()
        n = 0
        with self.lock:
            for a in self.agents.values():
                if a.get("status") in ("removed", "uninstalled"):
                    continue
                interval = int(a.get("interval") or 60)
                heard = max(float(a.get("last_rx") or now), self.up)
                exp = a.get("expect") or {}
                until = float(exp.get("until") or 0)
                if now <= max(heard + max(SILENT_FACTOR * interval, MIN_SILENT_S), until):
                    continue
                rec = (a.get("life") or {}).get("rec") or {}
                if a.get("status") == "stopped" and ((rec.get("bye") or rec.get("away") or {}).get("why") == "poweroff"):
                    continue                          # su gate firmó un apagado: no se le espera
                others = now - max(heard, until) >= SILENT_HIGH_S and self._neighbours(a, now)
                level = 2 if others else 1
                if level <= int(a.get("quiet") or 0):
                    continue
                since = _iso(float(a.get("last_rx") or now))[:16].replace("T", " ")
                why = {"restart": tr("it was restarting and did not come back"),
                       "shutdown": tr("the host was rebooting and did not come back"),
                       "pause": tr("the declared pause ended and it did not come back")}.get(exp.get("why"), "")
                text = tr("SILENT since {since} UTC ({m} without beats){why}: Arx stopped, frozen, cut off from the "
                          "network, or the host is down.", since=since, m=_mins(now - float(a.get("last_rx") or now)),
                          why=(": " + why) if why else "")
                if others:
                    text += " " + tr("Other servers of yours on the same network do answer.")
                if self.alert(a, "high" if others else "med", None if a.get("quiet") else "silent", text):
                    n += 1
                    a["quiet"] = level
                    if rec:
                        rec["quiet"] = level
                a["status"] = "silent"
            if n:
                self._save()
        return n

    def _neighbours(self, a: dict, now: float) -> bool:
        """¿Contesta otro servidor de esta misma red?"""
        return bool(a.get("net")) and any(
            b is not a and b.get("net") == a["net"] and b.get("status") == "ok"
            and now - float(b.get("last_rx") or 0) < MIN_SILENT_S for b in self.agents.values())

    def check_shutdowns(self, probe_fn=None) -> int:
        """Un «shutdown» sin el arranque siguiente: a los 10 min, si el servidor contesta todavía (alguno de los puertos
        que declaraba, desde la dirección de sus latidos), ese apagado no ocurrió o Arx no volvió después: crítico, una
        vez por apagado. Si no contesta, se está reiniciando: lo dice el silencio (check_silence) si no vuelve."""
        probe_fn = probe_fn or (lambda host, ports: outscan.scan(host, ports, concurrency=8))
        now = self.now()
        jobs = []
        with self.lock:
            for aid, a in self.agents.items():
                exp = a.get("expect") or {}
                since = exp.get("since")
                if exp.get("why") != "shutdown" or a.get("status") != "stopped" or exp.get("probed") \
                        or not isinstance(since, (int, float)) or now - since < SHUTDOWN_UP_S:
                    continue
                decl, addr = a.get("ports"), a.get("addr")
                if not outscan.scannable(addr, decl) or not (decl or {}).get("tcp"):
                    continue
                jobs.append((aid, addr, list(decl["tcp"])[:16], since))
        n = 0
        for aid, addr, ports, since in jobs:
            try:
                opened = probe_fn(addr, ports)
            except Exception:  # noqa: BLE001 - una prueba rota nunca tumba al testigo
                opened = None
            with self.lock:
                a = self.agents.get(aid)
                exp = (a or {}).get("expect") or {}
                if a is None or a.get("status") != "stopped" or exp.get("why") != "shutdown" \
                        or exp.get("since") != since:
                    continue          # latió mientras tanto
                if not opened:
                    continue
                exp["probed"] = self.now()
                a.setdefault("alerted", {})["silent"] = self.now()   # ya avisado: el silencio que sigue no se repite
                if self.alert(a, "crit", None, tr("it said it was shutting down {m} ago, but the server still answers "
                                                  "(port {p}/tcp) and Arx has not said it started again: a shutdown "
                                                  "that did not happen, or Arx did not come back after it. If it "
                                                  "wasn't you, someone may have used a shutdown to stop it.",
                                                  m=_mins(self.now() - since), p=min(opened))):
                    n += 1
                self._save()
        return n

    def _audit_line(self, a: dict, text: str, now: float) -> None:
        """0.1.3 (A19): el resumen sellado de una referencia, para tomarla cuando llegue."""
        from arx.modules import coldaudit
        try:
            coldaudit.heed(self.base, a["id"], text, now)
            self._doubt(a, text, now)
        except (OSError, config.LockTimeout) as e:
            print(f"witness audit: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)

    def _doubt(self, a: dict, text: str, now: float) -> None:
        """Un aviso serio sobre su núcleo: lo que diga desde dentro ya no basta. Se pide su auditoría o se dice la orden."""
        from arx.modules import coldaudit
        if '"incident"' not in text:
            return
        try:
            e = json.loads(text)
        except ValueError:
            return
        kind = str(e.get("finding_kind") or "") if isinstance(e, dict) else ""
        if not kind.startswith("rootkit_") and kind not in KERNEL_DOUBTS or e.get("kind") != "incident" \
                or e.get("sev") not in ("high", "crit"):
            return
        what, host = printable(e.get("detail") or "?")[:200], printable(a.get("host") or a.get("id", "?"))[:40]
        plan = coldaudit.suspect(self.base, a["id"], what, now)
        if plan.get("auto"):
            return
        self.alert(a, "high", "audit:ask", tr(
            "this server warned about its own kernel ({what}): from inside it cannot be checked. Check its disk from here: "
            "arx witness audit {host} {how}", what=what, host=host, how="--now" if plan.get("ready") else "--disk PATH"),
            throttle=6 * 3600)

    def audit_round(self) -> None:
        """Lo que tienen que decir las auditorías de disco, y lo que una cortada dejó en el proveedor, borrado."""
        from arx.modules import coldaudit, coldcloud
        with self.lock:
            rows = [(a, a["id"], printable(a.get("host") or a["id"])[:40], (a.get("last") or {}).get("boot_id"))
                    for a in self.agents.values()]
        for a, aid, host, boot in rows:
            for sev, text in coldaudit.news(self.base, aid, host, boot, self.now()):
                with self.lock:
                    self.alert(a, sev, None, text)
        for aid, left in coldcloud.collect(self.base):
            if left and (a := self.agents.get(aid)):
                with self.lock:
                    self.alert(a, "med", "audit:left", tr(
                        "an audit left something at the provider that could not be deleted (it is paid for): {e}. It is tried "
                        "again on its own; if it goes on, delete it in its console", e=printable("; ".join(left))[:400]),
                        throttle=86400)

    # aislar desde el proveedor (rc10, 4b): un rootkit no deshace un cortafuegos que no está en su máquina
    def _maybe_rootkit(self, a: dict, text: str) -> None:
        try:
            e = json.loads(text)
        except ValueError:
            return
        if not (isinstance(e, dict) and e.get("kind") == "incident" and e.get("sev") == "crit"
                and str(e.get("finding_kind") or "").startswith("rootkit_")):
            return
        cfg = isolate.load(self.base).get(a.get("id"))
        if not cfg or cfg.get("isolated"):
            return                       # «en curso» no para: un nuevo aviso reintenta desde donde se quedó
        host = printable(a.get("host") or a.get("id", "?"))[:40]
        what = printable(e.get("detail") or "?")[:200]
        if cfg.get("mode") != "auto":
            self.alert(a, "crit", "isolate:ask", tr("a kernel rootkit on this server ({what}). Isolate it from the "
                                                    "provider now (only management in, a forensic snapshot): "
                                                    "arx witness isolate {host} --now", what=what, host=host),
                       throttle=6 * 3600)
            return
        with self.lock:                  # comprobar y marcar, juntos: dos avisos a la vez no lanzan dos aislamientos
            if a.get("isolating"):
                return
            a["isolating"] = True

        def run():
            try:
                rec = isolate.isolate(self.base, a["id"], host, what)
                msg, sev = tr("ISOLATED from the provider after a kernel rootkit ({what}): firewall {fw} (only SSH from "
                              "your networks), {n} other firewall(s) removed, forensic snapshot {snap}. Undo: arx "
                              "witness isolate {host} --undo", what=what, fw=rec.get("firewall"),
                              n=len(rec.get("removed") or []), snap=rec.get("snapshot") or "-", host=host), "crit"
            except Exception as err:  # noqa: BLE001 — se dice; el aviso del rootkit ya salió por su cadena
                msg, sev = tr("could not isolate it from the provider: {e}", e=printable(err)[:200]), "crit"
            with self.lock:
                a.pop("isolating", None)
                self.alert(a, sev, None, msg)
                self._save()
        threading.Thread(target=run, name="arx-witness-isolate", daemon=True).start()

    # la vista desde fuera (rc10, 4b)
    def _scan_jobs(self, now: float) -> list[tuple[str, str, list[int] | None]]:
        """(agente, dirección, puertos: None = todos) de lo que toca ahora. Bajo el candado: solo leer y programar."""
        jobs = []
        with self.lock:
            for aid, a in self.agents.items():
                decl, addr = a.get("ports"), a.get("addr")
                if a.get("status") == "silent" or not decl:
                    continue
                st = a.setdefault("outscan", {})
                if not outscan.scannable(addr, decl):
                    st["skip"] = "nat"
                    if outscan.routed(addr, decl) and aid in nat_ok(self.base) and now >= float(st.get("next") or 0):
                        jobs.append((aid, addr, None))
                    continue
                st.pop("skip", None)
                sus = st.get("suspect")
                if sus:
                    if float(a.get("ports_at") or 0) > float(sus.get("at") or 0):   # ya hay un latido después
                        jobs.append((aid, addr, list(sus.get("ports") or [])))
                elif now >= float(st.get("next") or 0):
                    jobs.append((aid, addr, None))
        return jobs

    def _next_scan(self, now: float) -> float:
        return now + SCAN_EVERY_S * (0.7 + secrets.randbelow(600) / 1000)

    def scan_round(self, scan_fn=None) -> int:
        """Una vuelta del escáner: los avisos que dio. El escaneo corre fuera del candado (tarda minutos)."""
        scan_fn = scan_fn or outscan.scan
        alerts = 0
        for aid, addr, ports in self._scan_jobs(self.now()):
            t0 = self.now()
            with self.lock:
                nat = ((self.agents.get(aid) or {}).get("outscan") or {}).get("skip") == "nat"
                before = set(((self.agents.get(aid) or {}).get("ports") or {}).get("tcp") or [])
            sources: dict = {}
            try:
                opened = scan_fn(addr, ports if ports is not None else range(1, 65536), **({"sources": sources} if nat else {}))
            except Exception as e:  # un escaneo roto nunca tumba al testigo
                print(f"witness scan: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)
                opened = None
            now = self.now()
            with self.lock:
                a = self.agents.get(aid)
                if a is None:
                    continue
                st = a.setdefault("outscan", {})
                if opened is None:
                    st["next"] = now + 3600
                    st.pop("suspect", None)
                    self._save()
                    continue
                if nat:   # los puertos son los del router: cuáles acaban en el servidor lo sabe él, que ve llegar las llamadas
                    st["look"] = {"at": t0, "ports": [[p, int(sources.get(p) or 0)] for p in sorted(opened)[:256]]}
                    st["next"] = self._next_scan(now)
                    self._save()
                    continue
                decl = set((a.get("ports") or {}).get("tcp") or []) | before
                hidden = sorted(set(opened) - decl - ports_ok(self.base, aid))
                if ports is None:
                    st["last"] = {"at": t0, "took_s": round(now - t0, 1), "open": sorted(opened)[:256],
                                  "undeclared": hidden[:256]}
                    if hidden:
                        st["suspect"] = {"ports": hidden[:256], "at": now}   # se confirma tras el latido siguiente
                    else:
                        st["next"] = self._next_scan(now)
                else:
                    st.pop("suspect", None)
                    st["next"] = self._next_scan(now)
                    for port in hidden:
                        alerts += self.alert(
                            a, "high", f"hidden_port:{port}",
                            tr("port {p}/tcp answers from outside, but the server does not list it among its own: a "
                               "backdoor a rootkit hides from inside, or a port forwarded to another machine. "
                               "Check it from another machine: nc -vz {addr} {p}  ·  if it is yours:  arx witness "
                               "port-ok {host} {p}", p=port, addr=addr, host=printable(a.get("host") or aid)[:40]),
                            throttle=HIDDEN_REALERT_S)
                    st["confirmed"] = {"at": now, "hidden": hidden[:256]}
                self._save()
        return alerts

    def verify_copy(self, aid: str) -> dict:
        """La copia del testigo, entera, desde el ancla del emparejamiento (para un informe o un juicio)."""
        a = self.agents.get(aid) or next((x for x in self.agents.values() if x.get("host") == aid), None)
        if a is None:
            return {"ok": False, "problems": [{"what": tr("unknown server")}]}
        anc = (a.get("chain") or {}).get("anchor") or {}
        keys = {int(anc["ep"]): bytes.fromhex(anc["key"])} if _hex(anc.get("key"), 64) else {}
        for r in (a.get("chain") or {}).get("rekeys") or []:   # gatesign: las llaves sustituidas, desde su época
            if isinstance(r, dict) and isinstance(r.get("ep"), int) and _hex(r.get("key"), 64):
                keys.setdefault(r["ep"], bytes.fromhex(r["key"]))
        v = logchain.Verifier(keys, keys_for=anc.get("id"), chain_id=anc.get("id"), seq=anc.get("seq"),
                              head=anc.get("head"))
        fronts = [(f, got) for f in (a.get("chain") or {}).get("fs_from") or []
                  if (got := logchain.anchor_front(f)) is not None]
        if fronts and anc.get("id"):   # fsseal: con las fronteras según llegaron, cada una para su árbol
            v.judge.front, v.judge.want_tid = fronts[0][1][1], fronts[0][1][0]
            v.judge.later = {got[0]: got[1] for _f, got in fronts[1:]}
        # 0.1.2 (gatesign): en un servidor cuyo gate firma, lo que escribió su CLI llega sin sellar y lo ata la siguiente
        # línea del guardián: al final de la copia, aún no es un problema
        v.pending_ok = a.get("gate_signed") is True
        try:
            for n, raw in logchain.lines_of(self._copy_path(a["id"])):
                _cid, seq = _seq(raw)
                if _is_genesis(raw) and v.id != _cid:
                    v.kkey, v.kep, v.keys_for = None, None, None  # una cadena nueva: su ancla llegó en un latido
                v.feed(raw, n)
        except FileNotFoundError:
            pass
        v.finish()
        return {**v.report(), "host": a.get("host"), "agent": a["id"]}


SCANNER_EVERY_S = 60
KERNEL_DOUBTS = ("kernel_module_hidden", "kernel_code_load")


def scanner_loop(w: "Witness", stop: threading.Event, every: float = SCANNER_EVERY_S) -> None:
    """El hilo de la red del testigo: cada `every` s, los apagados sin arranque (check_shutdowns) y la vista desde
    fuera (scan_round). Un fallo de una vuelta no para las siguientes."""
    while not stop.wait(every):
        for step in (w.check_shutdowns, w.audit_round, w.scan_round):
            try:
                step()
            except Exception as e:
                print(f"witness scanner: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)


TIER_DIR = "/run/arx-console"
TIER_FILE = f"{TIER_DIR}/tier.json"
TIER_TTL_S = 15 * 86400          # lo que root dijo vale como la gracia de la licencia (14 días) y un margen


# los puertos que contestan desde fuera y son tuyos (un reenvío a otra máquina): en su propio fichero, porque los
# escribe la CLI mientras el servicio guarda agents.json
ANCHOR_URL = "https://telemetry.adsyslabs.com/network/v1/anchor/"


def _fetch_anchor(chain_id: str) -> dict | None:
    """El ancla de esa cadena en el relevo de la red de Arx (L3-2), o None (sin red, sin ancla). Nunca lanza."""
    import urllib.request
    try:
        req = urllib.request.Request(ANCHOR_URL + chain_id, headers={"User-Agent": "arx-witness"})
        with urllib.request.urlopen(req, timeout=5) as r:   # https fijo; lo que diga solo se compara
            data = json.loads(r.read(1 << 20) or b"{}")
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _fetch_node(node: str) -> dict | None:
    """Revisión A6: las cadenas que registró esa llave de red en el relevo, o None. Nunca lanza."""
    import urllib.request
    try:
        req = urllib.request.Request(ANCHOR_URL + "node/" + node, headers={"User-Agent": "arx-witness"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read(1 << 20) or b"{}")
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def ports_ok(base: Path, aid: str) -> set[int]:
    d = config.read_json(base / "ports_ok.json", {})
    v = d.get(aid) if isinstance(d, dict) else None
    return {int(x) for x in v or [] if isinstance(x, int) and 0 < x <= 65535}


def nat_ok(base: Path) -> set[str]:
    """Los agentes cuya dirección pública, la de un NAT, es de quien lleva este testigo: se puede mirar desde fuera."""
    d = config.read_json(base / "nat_ok.json", [])
    return {x for x in d if isinstance(x, str)} if isinstance(d, list) else set()


def set_nat_ok(which: str, remove: bool = False, base: Path | None = None) -> str | None:
    """El agente al que se aplicó (su nombre), o None si no hay uno solo con ese nombre o id."""
    base = base or base_dir()
    a = find_agent(which, base)
    if a is None:
        return None
    with _flock(base, "nat_ok"):
        _json_write(base / "nat_ok.json", sorted(nat_ok(base) - {a["id"]} if remove else nat_ok(base) | {a["id"]}))
    return str(a.get("host") or a["id"])


def find_agent(which: str, base: Path | None = None) -> dict | None:
    """El agente con ese id o ese nombre, si hay uno solo."""
    base = base or base_dir()
    agents = config.read_json(base / "agents.json", {})
    agents = agents if isinstance(agents, dict) else {}
    hits = [a for aid, a in agents.items() if aid == which or a.get("host") == which]
    return hits[0] if len(hits) == 1 else None


def set_port_ok(which: str, port: int, remove: bool = False, base: Path | None = None) -> str | None:
    """El agente al que se aplicó (su nombre), o None si no hay uno solo con ese nombre o id."""
    base = base or base_dir()
    agents = config.read_json(base / "agents.json", {})
    agents = agents if isinstance(agents, dict) else {}
    hits = [a for aid, a in agents.items() if aid == which or a.get("host") == which]
    if len(hits) != 1 or not 0 < port <= 65535:
        return None
    aid = hits[0]["id"]
    with _flock(base, "ports_ok"):
        d = config.read_json(base / "ports_ok.json", {})
        d = d if isinstance(d, dict) else {}
        cur = ports_ok(base, aid)
        d[aid] = sorted(cur - {port} if remove else cur | {port})
        _json_write(base / "ports_ok.json", d)
    return str(hits[0].get("host") or aid)


def _fleet_licensed() -> bool:
    """¿Más de 5 servidores? La consola corre con su propio usuario y no lee la licencia de root: root (el guardián
    tras validarla, y `arx console init`) publica su nivel en TIER_FILE, de root y solo legible por el grupo de la
    consola: la consola lo lee pero no lo puede escribir. Fuera de ese servicio (root, pruebas), la licencia misma."""
    try:
        with open(TIER_FILE, newline="\n") as f:
            d = json.load(f)
        if isinstance(d, dict) and d.get("tier") == "business" and time.time() < float(d.get("until") or 0):
            return True
    except (OSError, ValueError, TypeError):
        pass
    try:
        from arx import license
        return license.tier_allows("console_fleet")
    except Exception:  # noqa: BLE001
        return False


def publish_tier() -> bool:
    """Como root, si en este host hay una consola: su nivel de licencia, para que la consola lo lea."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not os.path.exists(UNIT):
        return False
    try:
        import pwd
        gid = pwd.getpwnam(USER).pw_gid
        from arx import license
        tier, _why = license.effective_tier()
        os.makedirs(TIER_DIR, mode=0o750, exist_ok=True)
        st = os.lstat(TIER_DIR)
        import stat as _stat
        if not _stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
            return False                   # un directorio que no es de root: nada se escribe ahí
        os.chown(TIER_DIR, 0, gid)
        os.chmod(TIER_DIR, 0o750)
        now = time.time()
        from arx.modules import safepath
        safepath.put(TIER_FILE, json.dumps({"tier": tier, "at": now, "until": now + TIER_TTL_S}), 0o640, (0, gid))
        return True
    except (OSError, KeyError, ValueError):
        return False


def _pause_until(pause: dict, now: float) -> float:
    """Hasta cuándo vale una pausa, para el testigo: número finito y nunca más de 24 h (revisión de seguridad: un root
    con la llave del latido callaba el aviso de silencio para siempre)."""
    import math
    try:
        until = float(pause.get("until") or now)
    except (TypeError, ValueError):
        return now
    if not math.isfinite(until):
        return now
    return min(until, now + 24 * 3600)


def _seq(raw: bytes) -> tuple[str | None, int | None]:
    obj = logchain.parse(raw)
    c = (obj or {}).get(logchain.FIELD)
    if isinstance(c, dict) and isinstance(c.get("seq"), int):
        return c.get("id"), c["seq"]
    return None, None


def _is_genesis(raw: bytes) -> bool:
    obj = logchain.parse(raw)
    c = (obj or {}).get(logchain.FIELD)
    return isinstance(c, dict) and "id" in c


# ── HTTPS ────────────────────────────────────────────────────────────────────
def tls_paths(base: Path | None = None) -> tuple[Path, Path]:
    d = (base or base_dir()) / "tls"
    return d / "cert.pem", d / "key.pem"


def ensure_cert(base: Path | None = None) -> str:
    """El certificado del testigo (EC P-256, 10 años, autofirmado: se fija por su sha256). Devuelve el pin."""
    cert, key = tls_paths(base)
    if not cert.exists() or not key.exists():
        cert.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(cert.parent, 0o700)
        r = runcmd.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-days", "3650", "-subj", "/CN=arx-witness", "-keyout", str(key),
                            "-out", str(cert)], capture_output=True, text=True, timeout=60)
        if r.returncode != 0 or not cert.exists():
            raise RuntimeError(tr("could not create the witness certificate with openssl: {e}",
                                  e=(r.stderr or "").strip()[:200]))
        os.chmod(key, 0o600)
    sign_key(base)   # 0.1.2 (gatesign): su llave propia, junto al certificado
    return pin_of(cert)


def sign_key_path(base: Path | None = None) -> Path:
    return (base or base_dir()) / "tls" / "sign.key"


def sign_key(base: Path | None = None) -> bytes:
    """0.1.2 (gatesign): the witness's own Ed25519 key (0600, made once): with it the witness signs what it saw of a
    host's earlier Arx when that host pairs again. Its public half goes with the pin in `arx witness pair`."""
    path = sign_key_path(base)
    path.parent.mkdir(parents=True, exist_ok=True)
    return config.secret_once(path)


def sign_public(base: Path | None = None) -> str:
    from arx import ed25519
    return ed25519.public_key(sign_key(base)).hex()


def pin_of(cert: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(textread(cert))
    return hashlib.sha256(der).hexdigest()


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "arx-witness"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # el journal no se llena con cada latido
        return

    def _send(self, status: int, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        if self.path == "/v1/health":
            return self._send(200, {"ok": True})
        return self._send(404, {"ok": False})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return self._send(413, {"ok": False, "error": "body"})
        try:
            obj = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._send(400, {"ok": False, "error": "json"})
        if not isinstance(obj, dict):
            return self._send(400, {"ok": False, "error": "json"})
        w = self.server.witness
        try:
            if self.path == "/v1/pair":
                status, out = w.pair(obj, self.client_address[0])
            elif self.path == "/v1/beat":
                status, out = w.beat(obj, self.client_address[0])
            elif self.path == "/v1/echo":   # B67: los cebos con un nombre del cliente
                from arx.modules import witness_echo
                status, out = witness_echo.exchange(w, obj, self.client_address[0])
            else:
                status, out = 404, {"ok": False}
        except Exception as e:  # una petición rara nunca tumba al testigo
            print(f"witness: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)
            status, out = 500, {"ok": False, "error": "internal"}
        return self._send(status, out)


class Server(http.server.ThreadingHTTPServer):
    """El TLS se negocia en el hilo de cada conexión (con su plazo), no en el que acepta: una conexión lenta no
    para a las demás. Como mucho MAX_CONCURRENT a la vez."""
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr, ctx: ssl.SSLContext, witness: Witness):
        self.ctx, self.witness = ctx, witness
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
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            with contextlib.suppress(OSError):
                tls.close()

    def handle_error(self, request, client_address):
        return  # una conexión que se corta a medias no es un error del testigo


def make_context(base: Path | None = None) -> ssl.SSLContext:
    cert, key = tls_paths(base)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def parse_listen(text: str | None) -> tuple[str, int]:
    text = (text or f"0.0.0.0:{DEFAULT_PORT}").strip()
    host, _, port = text.rpartition(":")
    host = host.strip("[]") or "0.0.0.0"
    return host, int(port or DEFAULT_PORT)


def _lab_overrides() -> None:
    """Solo para labs (minutos en vez de horas): los plazos por variable de entorno, nunca por debajo de 5 s."""
    for name, var in (("MIN_SILENT_S", "ARX_WITNESS_MIN_SILENT_S"), ("MONITOR_EVERY_S", "ARX_WITNESS_MONITOR_S")):
        raw = os.environ.get(var)
        if raw and raw.isdigit():
            globals()[name] = max(5 if name == "MIN_SILENT_S" else 1, int(raw))


def serve(listen: str | None = None, base: Path | None = None, ready=None) -> int:
    _lab_overrides()
    base = base or base_dir()
    pin = ensure_cert(base)
    w = Witness(base)
    w.up = w.now()
    w.anchor_fetch = _fetch_anchor   # L3-2: el servicio compara la pública inicial con la que recibió el relevo
    w.node_fetch = _fetch_node       # revisión A6: y las cadenas que registró antes la llave de red del nodo
    host, port = parse_listen(listen)
    cls = Server
    if ":" in host:
        import socket

        class cls(Server):  # noqa: N801
            address_family = socket.AF_INET6
    srv = cls((host, port), make_context(base), w)
    print(tr("▸ Arx witness listening on {h}:{p}  ·  certificate pin {pin}", h=host, p=srv.server_address[1],
             pin=pin), flush=True)
    print(tr("  {n} server(s) under watch · pair a new one with:  arx witness pair", n=len(w.agents)), flush=True)
    stop = threading.Event()

    def monitor():
        while not stop.wait(MONITOR_EVERY_S):
            try:
                w.check_silence()
            except Exception as e:
                print(f"witness monitor: {type(e).__name__}: {printable(e)[:200]}", file=sys.stderr, flush=True)

    threading.Thread(target=vitals.keep, args=(monitor,), name="arx-witness-monitor", daemon=True).start()
    threading.Thread(target=vitals.keep, args=(scanner_loop, w, stop), name="arx-witness-scanner", daemon=True).start()
    from arx.modules import witness_echo
    threading.Thread(target=vitals.keep, args=(witness_echo.loop, w, stop), name="arx-witness-echo", daemon=True).start()
    if ready is not None:
        ready(srv)
    try:
        srv.serve_forever(poll_interval=1.0)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        srv.server_close()
    return 0


# ── instalar como servicio (en el host testigo) ──────────────────────────────
UNIT = "/etc/systemd/system/arx-witness.service"
USER = "arx-witness"
STATE = "/var/lib/arx-witness"


def unit_text(exec_start: str, listen: str, with_creds: bool, console_ui: str | None = None) -> str:
    # solo los canales de aviso de este host (nunca llaves de API ni el hash de la palabra), privados al servicio
    creds = ("# the alert channels of this host only (Telegram/webhook), read-only and private to the service\n"
             f"LoadCredential=config.json:{CREDS_DIR}/config.json\nLoadCredential=secrets.json:{CREDS_DIR}/secrets.json\n"
             "Environment=ARX_CONFIG_DIR=%d\n") if with_creds else ""
    command = f"console serve --listen {listen} --ui {console_ui}" if console_ui else f"witness serve --listen {listen}"
    what = ("Arx console - your servers on one screen, and their witness" if console_ui else
            "Arx witness - notices when a protected server goes silent or its log is tampered with")
    return f"""[Unit]
Description={what}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={USER}
Group={USER}
ExecStart={exec_start} {command}
Environment=ARX_WITNESS_DIR={STATE} ARX_STATE_DIR={STATE}/state
{creds}StateDirectory=arx-witness arx-witness/state
StateDirectoryMode=0700
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
MemoryMax=256M
CPUQuota=50%
TasksMax=128

[Install]
WantedBy=multi-user.target
"""


CREDS_DIR = "/etc/arx/witness-credentials"


def _write_creds() -> bool:
    """Solo lo que el testigo necesita para avisarte: los canales (Telegram, webhook) y el idioma. Nunca las llaves de
    API, la licencia ni el hash de tu palabra (revisión de seguridad de la fase 3). El token del bot, si lo guarda el gate
    de este servidor, con una cuenta; sin ella se queda el que el testigo ya tuviera."""
    from arx import notify
    from arx.modules import destkeys
    cfg = config.load_config() or {}
    ready = destkeys.account_for("operate", "witness install", [notify.BOT_TOKEN])
    token = notify.bot_token()
    if not ready:
        print(tr("⚠ Arx's gate keeps the bot's token and it was not given to the witness: it goes on with the one it had, "
                 "if any. Repeat with an Arx account:  sudo arx witness install"))
    if not (cfg.get("notify") or token):
        return False
    os.makedirs(CREDS_DIR, mode=0o700, exist_ok=True)
    config.write_file(os.path.join(CREDS_DIR, "config.json"),
                      json.dumps({k: cfg[k] for k in ("notify", "language") if k in cfg}))
    path = os.path.join(CREDS_DIR, "secrets.json")
    if ready or not os.path.exists(path):
        config.write_file(path, json.dumps({"telegram_bot_token": token} if token else {}))
    return True


def install(listen: str | None = None, exec_start: str | None = None, console_ui: str | None = None) -> int:
    """Como root solo lo que exige root (el usuario, la unidad, las credenciales de aviso). El directorio del testigo
    lo crea systemd (StateDirectory) a nombre del usuario y el certificado lo genera el propio servicio sin root: root
    nunca escribe ni cambia el dueño de nada dentro de un directorio que controla otro usuario (revisión de seguridad
    de la fase 3: un enlace plantado ahí convertía un chown de root en la lectura de /etc/shadow)."""
    from arx.modules import service
    if not (sys.platform.startswith("linux") and os.geteuid() == 0):
        print(tr("Requires Linux + root with systemd."))
        return 1
    host, port = parse_listen(listen)
    listen = f"{host}:{port}"
    try:
        if runcmd.run(["id", "-u", USER], capture_output=True, timeout=30).returncode != 0:
            r = runcmd.run(["useradd", "--system", "--no-create-home", "--home-dir", STATE, "--shell",
                            "/usr/sbin/nologin", USER], capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                print(tr("could not create the {u} user: {e}", u=USER, e=r.stderr.strip()[:200]))
                return 1
    except subprocess.TimeoutExpired as e:
        print(tr("could not create the {u} user: {cmd} did not answer in {s} s", u=USER, cmd=e.cmd[0], s=e.timeout))
        return 1
    except OSError as e:
        print(tr("could not create the {u} user: {e}", u=USER, e=e))
        return 1
    try:
        with_creds = _write_creds()
        service.write_unit(UNIT, unit_text(exec_start or service._default_exec(), listen, with_creds, console_ui))
    except OSError as e:
        service.say_not_written([(e.filename or UNIT, e)])
        return 1
    for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "arx-witness.service"],
                ["systemctl", "restart", "arx-witness.service"]):   # restart: de testigo a consola, sin parar a mano
        runcmd.run(cmd, capture_output=True, timeout=60)
    _accept_own_port(port)
    cert, _key = tls_paths(Path(STATE))
    for _ in range(60):          # el servicio crea su certificado al arrancar
        if cert.exists():
            break
        time.sleep(0.5)
    drop_privileges(Path(STATE))  # leer el pin ya como el usuario del testigo
    try:
        pin = pin_of(cert)
    except (OSError, ValueError):
        print(tr("The witness did not create its certificate: journalctl -u arx-witness"))
        return 1
    print(tr("✓ Arx witness installed and running on port {p} (user {u}, no root).", p=port, u=USER))
    print(tr("  certificate pin: {pin}", pin=pin))
    print(tr("  alerts: {v}", v=tr("this host's Arx channels") if with_creds else
             tr("journal only (configure Arx alerts on this host with arx setup, then run install again)")))
    print(tr("  next: arx witness pair  (here) → arx witness add … (on each server to protect)"))
    return 0


def drop_privileges(base: Path | None = None) -> bool:
    """Si somos root y el directorio del testigo es de otro usuario, este proceso pasa a ser ese usuario antes de
    tocar nada dentro (la CLI: pair, agents, verify; el final de install). Sin vuelta atrás: el proceso termina."""
    base = base or base_dir()
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        st = os.lstat(base)
    except OSError:
        return False
    import stat as _stat
    if not _stat.S_ISDIR(st.st_mode) or st.st_uid == 0:
        return False
    os.setgroups([])
    os.setgid(st.st_gid)
    os.setuid(st.st_uid)
    return True


def _accept_own_port(port: int) -> None:
    """Si este host también corre Arx, su propio puerto del testigo no es un oyente nuevo sospechoso."""
    try:
        from arx.modules import baseline
        b = baseline.load()
        if b and b["meta"].get("sealed"):
            baseline.accept("listen_ports", f"tcp:{port}")
    except Exception:
        pass


def print_pair(base: Path | None = None, url_hint: str | None = None) -> int:
    base = base or base_dir()
    cert, _key = tls_paths(base)
    if not cert.exists():
        print(tr("There is no witness here yet: arx witness install (or arx witness serve)."))
        return 1
    code = new_code(base)
    pin = pin_of(cert)
    key = sign_public(base)
    host = url_hint or f"https://{os.uname().nodename}:{DEFAULT_PORT}"
    print(tr("One-time pairing code (15 minutes): {code}", code=code))
    print(tr("On the server to protect, run:"))
    print(f"  arx witness add {host} --pin {pin} --key {key}")
    print(tr("  (it asks for the code; use the address at which that server reaches this one)"))
    return 0


def print_agents(base: Path | None = None) -> int:
    w = Witness(base, quiet=True)
    if not w.agents:
        print(tr("No servers under this witness yet (arx witness pair)."))
        return 0
    now = time.time()
    for a in sorted(w.agents.values(), key=lambda x: str(x.get("host"))):
        ago = int(now - float(a.get("last_rx") or now))
        ch = a.get("chain") or {}
        print(f"  {printable(a.get('host'))[:40]:40} {a.get('status', '?'):11} "
              + tr("last beat {s} s ago · log {n} lines (seq {seq}) · {v}", s=ago, n=a.get("copy_lines", 0),
                   seq=ch.get("seq"), v=printable((a.get("last") or {}).get("version") or a.get("version"))[:20]))
        st = a.get("outscan") or {}
        if st.get("skip") == "nat":
            on, look = a.get("id") in nat_ok(w.base), st.get("look") or {}
            print("  " + " " * 40 + (
                tr("from outside: not scanned, it is behind a NAT (if that address is yours: arx witness nat-ok {host})",
                   host=printable(a.get("host") or a.get("id"))[:40]) if not on else
                tr("from outside, behind a NAT: not scanned yet") if not look else
                tr("from outside, behind a NAT: {o} open · {ago} min ago", o=len(look.get("ports") or []),
                   ago=int((now - float(look.get("at") or now)) / 60))))
        elif (last := st.get("last")):
            print("  " + " " * 40 + tr("from outside: {o} open, {u} undeclared · {ago} min ago",
                                       o=len(last.get("open") or []), u=len(last.get("undeclared") or []),
                                       ago=int((now - float(last.get("at") or now)) / 60)))
    return 0
