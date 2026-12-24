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

from arx import __version__, config, runcmd
from arx.i18n import tr
from arx.modules import vitals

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
_active: dict[str, tuple] = {}       # lo vigente según CrowdSec: valor (IP o red) → (red, cuándo caduca)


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
    if not raw or len(raw) > 64 or not all(c in "0123456789abcdefABCDEF.:/" for c in raw):
        return None   # solo cifras y separadores: una zona IPv6 («%eth0») o cualquier otra cosa rompería la tanda de nft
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
    handlers = [_NoRedirect()]
    if u.scheme == "https":
        handlers.append(urllib.request.HTTPSHandler(context=tls_context(s.get("ca"))))
    with urllib.request.build_opener(*handlers).open(req, timeout=TIMEOUT_S) as r:  # noqa: S310 (URL comprobada)
        return json.loads(r.read(64 * 1024 * 1024) or b"{}") or {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Una LAPI que redirige no se sigue: urllib copiaría la clave del bouncer (X-Api-Key) al destino nuevo."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not followed (use the final LAPI URL)",
                                     headers, fp)


# ── nftables ─────────────────────────────────────────────────────────────────
def _nft(script: str) -> bool:
    """Una transacción de Arx (own_change): no obliga al barrido siguiente a volver a preguntar por cada bloqueo."""
    from arx.modules import response

    def run():
        return runcmd.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=60)
    try:
        r = response.own_change(run)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


DROPS = ("ip saddr @cs_block4 drop", "ip6 saddr @cs_block6 drop")


def set_lines() -> list[str]:
    return [f"add set inet arx {name} {{ type ipv{fam}_addr; flags interval, timeout; }}" for fam, name in SETS.items()]


def ensure_sets() -> bool:
    """Los conjuntos de CrowdSec y sus reglas en la tabla de Arx (input y forward), si faltan."""
    from arx.modules import response
    if not response._nft_setup():
        return False
    from arx.modules import netcover
    rules = netcover._present()
    if rules is None:   # sin saber qué hay, nada: las reglas quedarían dos veces
        return False
    script = [line for line, name in zip(set_lines(), SETS.values()) if f"set {name} " not in rules]
    for chain in ("input", "forward"):
        body = response._nft_chain(rules, chain)
        if "@cs_block4" not in body:
            # 0.1.2 · lim-red (revisión #13): en cabeza, pero DETRÁS de la exención de los sockets de Arx (marca y
            # cgroup de su servicio): una decisión de CrowdSec sobre la IP de un servicio que usa Arx no le corta
            own = re.search(r'cgroupv2 level 2 "[^"]+" socket mark 0x0*30a5 (?:meta mark set 0x0*30a5 )?accept # handle (\d+)', body)
            at = f"add rule inet arx {chain} position {own.group(1)}" if own else f"insert rule inet arx {chain}"
            script += [f"{at} {rule}" for rule in reversed(DROPS)]
    return _nft("\n".join(script) + "\n") if script else True


def _apply_ops(dels: list[tuple[str, int]], adds: list[tuple[str, int, float]], runner, flush: bool = False) -> bool:
    """Una transacción: (vaciar), bajas y altas. Si falla (una baja de algo que ya caducó solo en el kernel), las
    operaciones se repiten de una en una, y lo que falle se dice."""
    lines = [f"flush set inet arx {name}" for name in SETS.values()] if flush else []
    lines += [f"delete element inet arx {SETS[fam]} {{ {value} }}" for value, fam in dels]
    by = {4: [], 6: []}
    for value, fam, ttl in adds:
        by[fam].append(f"{value} timeout {max(1, int(ttl))}s")
    for fam, vals in by.items():
        for i in range(0, len(vals), 5000):
            lines.append(f"add element inet arx {SETS[fam]} {{ {', '.join(vals[i:i + 5000])} }}")
    if not lines:
        return True
    if runner("\n".join(lines) + "\n"):
        return True
    ok = True
    for line in lines:
        if not runner(line + "\n") and not line.startswith("delete "):
            ok = False
    return ok


def _net(value: str):
    return ipaddress.ip_network(value, strict=False)


def _covered(net, kernel: dict) -> bool:
    """¿Lo cubre ya un rango que está en el kernel?"""
    return any(other != net and net.version == other.version and net.subnet_of(other)
               for other in (k[0] for k in kernel.values()))


def plan(active: dict, kernel: dict, now: float) -> tuple[list, list]:
    """Lo que hay que quitar y poner en el kernel para que tenga exactamente los elementos de NIVEL SUPERIOR de lo
    vigente: un rango y una IP de dentro, o dos rangos anidados, no caben juntos en un conjunto de intervalos (nft
    rechaza el lote entero), así que lo cubierto se recuerda y se instala cuando lo que lo cubría se va."""
    live = {v: (n, exp) for v, (n, exp) in active.items() if exp > now}
    top: dict = {}
    for v, (n, exp) in sorted(live.items(), key=lambda kv: kv[1][0].prefixlen):
        if not _covered(n, top):
            top[v] = (n, exp)
    dels = [(v, k[0].version) for v, k in kernel.items() if v not in top and k[1] > now]
    adds = [(v, n.version, exp - now) for v, (n, exp) in top.items()
            if v not in kernel or kernel[v][1] <= now or abs(kernel[v][1] - exp) > 1]
    return dels, adds


def _never() -> set[str]:
    from arx.modules import response
    out = set(response._never_block_ips())
    out |= {str(x) for x in response._out_of_bounds(config.load_config()) if "." in str(x) or ":" in str(x)}
    return out


_kernel: dict[str, tuple] = {}       # lo que Arx puso en el kernel: valor → (red, cuándo caduca)


def handle(stream: dict, now: float | None = None, runner=_nft, never: set[str] | None = None,
           startup: bool = False) -> dict:
    """Aplica una respuesta del flujo de decisiones. Con `startup` (al arrancar o al volver la conexión) la respuesta
    es el estado entero: lo que CrowdSec levantó mientras tanto sale del kernel."""
    now = time.time() if now is None else now
    never = _never() if never is None else never
    if startup:
        _active.clear()
    added, refused, deleted = 0, 0, 0
    for d in (stream.get("new") or [])[:MAX_DECISIONS]:
        got = accept(d, never)
        if got is None:
            refused += 1
            continue
        value, _fam, ttl = got
        prev = _active.get(value)
        _active[value] = (_net(value), max(now + ttl, prev[1] if prev else 0))
        added += 1
    for d in (stream.get("deleted") or [])[:MAX_DECISIONS]:
        try:
            net = _net(str((d or {}).get("value") or ""))
        except ValueError:
            continue
        value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        deleted += _active.pop(value, None) is not None
    for v in [v for v, (_n, exp) in _active.items() if exp <= now]:
        _active.pop(v, None)
    if startup:   # el kernel, desde cero y en la misma transacción: nunca un instante sin los bloqueos vigentes
        _kernel.clear()
        dels, adds = plan(_active, {}, now)
        ok = _apply_ops([], adds, runner, flush=True)
    else:
        dels, adds = plan(_active, _kernel, now)
        ok = _apply_ops(dels, adds, runner)
    if ok:
        for v, _fam in dels:
            _kernel.pop(v, None)
        for v, _fam, _ttl in adds:
            _kernel[v] = _active[v]
        for v in [v for v, k in _kernel.items() if k[1] <= now]:
            _kernel.pop(v, None)
    _state.update(active=len(_active), applied=_state["applied"] + added, removed=_state["removed"] + deleted,
                  refused=_state["refused"] + refused, kernel=len(_kernel))
    return {"added": added, "deleted": deleted, "refused": refused, "ok": ok, "kernel": len(_kernel)}


def _state_path():
    return config.state_dir() / "crowdsec.json"


def _persist(last: list) -> None:
    """El estado, para `arx intel` y `arx doctor` (otro proceso): solo si cambió algo que se ve."""
    view = {k: _state[k] for k in ("mode", "error", "active", "refused")}
    if view != last[0] or time.time() - (last[1] or 0) > 60:
        config.write_json(_state_path(), {**_state, "at": time.time()}, soft=True)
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
                out = handle(fetch(startup), startup=startup)
                if not out["ok"]:
                    raise OSError("nftables did not take every decision (see arx intel)")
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


_thread: list = [None]


def start() -> bool:
    """Una sola vez: mientras el hilo viva (también fallando o apagado) no se arranca otro."""
    if not settings()["enabled"]:
        return False
    if _thread[0] is not None and _thread[0].is_alive():
        return True
    _state["mode"] = "starting"
    _stop.clear()
    _thread[0] = threading.Thread(target=vitals.keep, args=(_loop,), name="arx-crowdsec", daemon=True)
    _thread[0].start()
    return True


def flush() -> None:
    """Quitar CrowdSec: sus conjuntos se vacían (los bloqueos de Arx no se tocan)."""
    _active.clear()
    _kernel.clear()
    _nft("".join(f"flush set inet arx {name}\n" for name in SETS.values()))


def status() -> dict:
    return dict(_state)


def describe() -> str:
    st = status()
    if st["mode"] == "off":
        return tr("CrowdSec: off")
    return tr("CrowdSec: {mode} · {n} decisions in force · {r} refused", mode=st["mode"], n=st["active"],
              r=st["refused"])
