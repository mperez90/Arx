"""Arx · crowdsec — las decisiones de tu CrowdSec, aplicadas por Arx (bouncer) (W11, 0.1.0).

Arx lee el flujo de decisiones de la LAPI de CrowdSec (`GET /v1/decisions/stream`, con una clave de bouncer:
`cscli bouncers add arx`) y las aplica en su tabla de nftables, en conjuntos propios (`cs_block4`, `cs_block6`, con
rangos y caducidad), aparte de lo que Arx bloquea por su cuenta: `arx undo` no los mezcla y quitar CrowdSec los vacía.

Lo que llega de fuera es dato hostil hasta que se demuestra lo contrario (una LAPI comprometida podría intentar que Arx
te deje fuera):
  · solo decisiones `ban` de alcance `Ip` o `Range`; nada más grande que /16 en IPv4 ni que /32 en IPv6;
  · nunca una IP que Arx no bloquea nunca (las del host, tu sesión SSH de gestión, la lista fuera de límites);
  · la duración se respeta, con un máximo de 7 días y un mínimo de un minuto;
  · la LAPI por http:// solo en este mismo host; si no, https:// con el certificado verificado.

Y en el otro sentido, lo que Arx detecta (fuerza bruta, escaneos, credenciales adivinadas, reverse shells) puede
llegar a CrowdSec como alerta con el destino de exportación `crowdsec` (export/sinks.py): así tus otros bouncers
bloquean también lo que vio Arx.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from arx import __version__, config
from arx.i18n import tr

SECRET = "crowdsec_bouncer_key"
DEFAULT_LAPI = "http://127.0.0.1:8080"
POLL_S = 10.0
TIMEOUT_S = 10.0
MAX_TTL_S = 7 * 86400
MIN_TTL_S = 60
MIN_PREFIX = {4: 16, 6: 32}
MAX_DECISIONS = 200_000
SETS = {4: "cs_block4", 6: "cs_block6"}
_DUR = re.compile(r"(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)")   # las largas primero: «ms» no es «m» + «s»

_state = {"mode": "off", "error": None, "active": 0, "applied": 0, "removed": 0, "refused": 0, "last_ok": None}
_stop = threading.Event()
_active: dict[str, float] = {}       # valor (IP o red) → cuándo caduca (time.time)


def settings(cfg: dict | None = None) -> dict:
    cfg = config.load_config() if cfg is None else cfg
    c = cfg.get("crowdsec") if isinstance(cfg.get("crowdsec"), dict) else {}
    return {"lapi": str(c.get("lapi") or DEFAULT_LAPI).rstrip("/"), "enabled": bool(key()) and not c.get("off"),
            "poll_s": float(c.get("poll_s") or POLL_S), "ca": c.get("ca")}


def key() -> str | None:
    v = config.load_secrets().get(SECRET)
    return v if isinstance(v, str) and v else None


def parse_duration(text) -> float | None:
    """Una duración de Go («3h59m40.5s», «-1s» si ya caducó) en segundos."""
    s = str(text or "").strip()
    neg = s.startswith("-")
    total, pos = 0.0, 0
    s = s.lstrip("-")
    for m in _DUR.finditer(s):
        if m.start() != pos:
            return None
        n, unit = float(m.group(1)), m.group(2)
        total += n * {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}[unit]
        pos = m.end()
    if pos != len(s) or not s:
        return None
    return -total if neg else total


def accept(decision: dict, never: set[str]) -> tuple[str, int, float] | None:
    """(valor normalizado, familia, segundos) de una decisión que Arx aplicaría; None si no."""
    if not isinstance(decision, dict) or str(decision.get("type", "")).lower() != "ban":
        return None
    scope = str(decision.get("scope", "")).lower()
    raw = str(decision.get("value") or "")
    try:
        if scope == "ip":
            net = ipaddress.ip_network(ipaddress.ip_address(raw))
        elif scope == "range":
            net = ipaddress.ip_network(raw, strict=False)
        else:
            return None
    except ValueError:
        return None
    if net.prefixlen < MIN_PREFIX[net.version]:
        return None   # un rango enorme no se aplica: una LAPI comprometida no puede dejarte fuera de medio internet
    if net.is_loopback or net.is_unspecified or net.is_multicast or net.is_link_local:
        return None
    for ip in never:
        try:
            if ipaddress.ip_address(ip) in net:
                return None
        except ValueError:
            continue
    ttl = parse_duration(decision.get("duration"))
    if ttl is None or ttl <= 0:
        return None
    value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    return value, net.version, max(MIN_TTL_S, min(MAX_TTL_S, ttl))


# ── la LAPI ──────────────────────────────────────────────────────────────────
def fetch(startup: bool, cfg: dict | None = None, http=None) -> dict:
    s = settings(cfg)
    from arx.export.transports import check_url, tls_context
    u = check_url(s["lapi"])
    url = f"{s['lapi']}/v1/decisions/stream?startup={'true' if startup else 'false'}"
    if http:
        return http(url)
    req = urllib.request.Request(url, headers={"X-Api-Key": key() or "", "User-Agent": f"arx/{__version__}"})
    ctx = tls_context(s.get("ca")) if u.scheme == "https" else None
    with urllib.request.urlopen(req, timeout=TIMEOUT_S, context=ctx) as r:  # noqa: S310 (URL comprobada)
        return json.loads(r.read(64 * 1024 * 1024) or b"{}") or {}


# ── nftables ─────────────────────────────────────────────────────────────────
def _nft(script: str) -> bool:
    """Una transacción de Arx (own_change): no obliga al barrido siguiente a volver a preguntar por cada bloqueo."""
    from arx.modules import response

    def run():
        return subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=60)
    try:
        r = response.own_change(run)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def ensure_sets() -> bool:
    """Los conjuntos de CrowdSec y sus reglas en la tabla de Arx (input y forward), si faltan."""
    from arx.modules import response
    if not response._nft_setup():
        return False
    try:
        rules = subprocess.run(["nft", "list", "table", "inet", "arx"], capture_output=True, text=True,
                               timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    script = []
    for fam, name in SETS.items():
        if f"set {name} " not in rules:
            script.append(f"add set inet arx {name} {{ type ipv{fam}_addr; flags interval, timeout; }}")
    for chain in ("input", "forward"):
        if "@cs_block4" not in response._nft_chain(rules, chain):
            script.append(f"insert rule inet arx {chain} ip saddr @cs_block4 drop")
            script.append(f"insert rule inet arx {chain} ip6 saddr @cs_block6 drop")
    return _nft("\n".join(script) + "\n") if script else True


def apply(new: list[tuple[str, int, float]], deleted: list[tuple[str, int]], runner=_nft) -> bool:
    """Altas y bajas en lotes. Una baja de algo que ya caducó solo en el kernel no tumba el lote: se repite una a una."""
    ok = True
    if new:
        for i in range(0, len(new), 5000):
            chunk = new[i:i + 5000]
            by = {4: [], 6: []}
            for value, fam, ttl in chunk:
                by[fam].append(f"{value} timeout {int(ttl)}s")
            script = "".join(f"add element inet arx {SETS[f]} {{ {', '.join(v)} }}\n" for f, v in by.items() if v)
            ok = runner(script) and ok
    if deleted:
        script = "".join(f"delete element inet arx {SETS[fam]} {{ {value} }}\n" for value, fam in deleted)
        if not runner(script):
            for value, fam in deleted:
                runner(f"delete element inet arx {SETS[fam]} {{ {value} }}\n")
    return ok


def _never() -> set[str]:
    from arx.modules import response
    out = set(response._never_block_ips())
    out |= {str(x) for x in response._out_of_bounds(config.load_config()) if "." in str(x) or ":" in str(x)}
    return out


def handle(stream: dict, now: float | None = None, runner=_nft, never: set[str] | None = None) -> dict:
    """Aplica una respuesta del flujo de decisiones. Devuelve lo que hizo."""
    now = time.time() if now is None else now
    never = _never() if never is None else never
    adds, dels, refused = [], [], 0
    for d in (stream.get("new") or [])[:MAX_DECISIONS]:
        got = accept(d, never)
        if got is None:
            refused += 1
            continue
        value, fam, ttl = got
        adds.append(got)
        _active[value] = now + ttl
    for d in (stream.get("deleted") or [])[:MAX_DECISIONS]:
        raw = str((d or {}).get("value") or "")
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if _active.pop(value, None) is not None:
            dels.append((value, net.version))
    for v in [v for v, exp in _active.items() if exp <= now]:
        _active.pop(v, None)
    ok = apply(adds, dels, runner)
    _state.update(active=len(_active), applied=_state["applied"] + len(adds), removed=_state["removed"] + len(dels),
                  refused=_state["refused"] + refused)
    return {"added": len(adds), "deleted": len(dels), "refused": refused, "ok": ok}


def _state_path():
    return config.state_dir() / "crowdsec.json"


def _persist(last: list) -> None:
    """El estado, para `arx intel` y `arx doctor` (otro proceso): solo si cambió algo que se ve."""
    view = {k: _state[k] for k in ("mode", "error", "active", "refused")}
    if view != last[0] or time.time() - (last[1] or 0) > 60:
        config.write_json(_state_path(), {**_state, "at": time.time()})
        last[0], last[1] = view, time.time()


def saved_status() -> dict:
    return config.read_json(_state_path(), {}) or {}


def _loop() -> None:
    startup = True
    last: list = [None, None]
    while not _stop.is_set():
        s = settings()
        try:
            if not s["enabled"]:
                _state.update(mode="off")
            else:
                if startup and not ensure_sets():
                    raise OSError("nftables: could not prepare the CrowdSec sets")
                handle(fetch(startup))
                startup = False
                _state.update(mode="on", error=None, last_ok=time.time())
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
            _state.update(mode="failing", error=f"{type(e).__name__}: {e}"[:200])
            startup = True   # al volver, el estado entero otra vez (lo que cambió mientras no había conexión)
        except Exception as e:  # noqa: BLE001 - el bouncer nunca tumba al guardián
            _state.update(mode="failing", error=f"{type(e).__name__}: {e}"[:200])
        try:
            _persist(last)
        except OSError:
            pass
        _stop.wait(s["poll_s"])


def start() -> bool:
    if not settings()["enabled"]:
        return False
    if _state["mode"] in ("on", "starting"):
        return True
    _state["mode"] = "starting"
    _stop.clear()
    threading.Thread(target=_loop, name="arx-crowdsec", daemon=True).start()
    return True


def flush() -> None:
    """Quitar CrowdSec: sus conjuntos se vacían (los bloqueos de Arx no se tocan)."""
    _active.clear()
    _nft("".join(f"flush set inet arx {name}\n" for name in SETS.values()))


def status() -> dict:
    return dict(_state)


def describe() -> str:
    st = status()
    if st["mode"] == "off":
        return tr("CrowdSec: off")
    return tr("CrowdSec: {mode} · {n} decisions in force · {r} refused", mode=st["mode"], n=st["active"],
              r=st["refused"])
