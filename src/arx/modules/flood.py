"""Arx · flood: una inundación se frena en el host sin cortar a los legítimos (B1, 0.1.0)

Tres capas, de la más barata a la más fina:

  · Núcleo, por origen (nftables, cadena `flood_in` de la tabla de Arx, desde input y forward: los puertos que publica
    Docker llegan por forward). Una IP pública que abre conexiones nuevas más deprisa que `new_per_s` (ráfaga `burst`)
    o que mantiene más de `concurrent` a la vez queda marcada en `flood_r`/`flood_c` (10 min, se renueva mientras
    siga). En observación solo se marca y se avisa. Con `--enforce`, el propio núcleo la frena en ese instante: a
    `throttle_per_s` conexiones nuevas por segundo y no más de `concurrent` abiertas; lo ya abierto sigue, y los demás
    orígenes ni se enteran. No hay corte: quien comparte esa IP (una oficina tras un NAT) sigue entrando, despacio. Se
    suelta sola a los 10 min de parar, o con `arx unblock <ip>`. Nunca se marcan las redes privadas (un balanceador,
    los contenedores), las IP del propio host, las de una sesión SSH ya autenticada ni las de `flood.allow`.
  · Núcleo, SYN y conntrack (/proc, sin proceso): una ráfaga de SYN cookies es una inundación SYN que el núcleo ya
    aguanta (se dice); con las cookies apagadas, la cola de SYN se llena y se pierden conexiones legítimas: con
    `--enforce` se encienden (reversible). La tabla de conntrack casi llena tira conexiones nuevas: se dice con cómo
    ampliarla.
  · Capa 7, de los registros del servidor web (los mismos que ya lee la vigilancia de autenticación): una IP con más
    de `http_rps` peticiones por segundo con forma de inundación (casi todas a la misma ruta, o casi todas errores) y
    que el núcleo confirma como par TCP de verdad (una cabecera X-Forwarded-For falsa no basta para frenar a otro) se
    estrangula con el tarpit. Un rastreador variado y sin errores solo se dice.
"""
from __future__ import annotations

import ipaddress
import os
import re
import time
from collections import Counter

from arx.i18n import tr
from arx.textio import textlines

DEFAULTS = {"enabled": True, "new_per_s": 100, "burst": 200, "concurrent": 300, "throttle_per_s": 5,
            "http_rps": 20}
LIMITS = {"new_per_s": (10, 100000), "burst": (10, 200000), "concurrent": (20, 100000), "throttle_per_s": (1, 1000),
          "http_rps": (2, 100000)}
PRIVATE = {4: ("10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"),
           6: ("::1/128", "fc00::/7", "fe80::/10")}
CHAIN = "flood_in"
FLAG_MIN = 10                      # minutos que una IP queda marcada tras su último exceso
REPORT_AGAIN_S = 600               # la misma IP y lo mismo, otra vez, como mucho cada 10 min
ALLOW_MAX = 512


def settings(cfg: dict | None) -> dict:
    raw = (cfg or {}).get("flood") or {}
    st = dict(DEFAULTS)
    if raw.get("enabled") is False:
        st["enabled"] = False
    for k, (lo, hi) in LIMITS.items():
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
            st[k] = v
    allow = []
    for a in (raw.get("allow") or [])[:ALLOW_MAX]:
        try:
            allow.append(str(ipaddress.ip_network(str(a), strict=False)))
        except ValueError:
            continue
    st["allow"] = allow
    return st


def marker(st: dict, enforce: bool) -> str:
    return f"arx-flood:{'enforce' if enforce else 'observe'}:{st['new_per_s']}:{st['burst']}:{st['concurrent']}:" \
           f"{st['throttle_per_s']}"


def _sets_cmds() -> list[list[str]]:
    T = ["nft", "add", "set", "inet", "arx"]
    out = []
    for fam, typ in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        out += [T + [f"flood_ok{fam}", "{", "type", f"{typ};", "flags", "interval;", "}"],
                T + [f"fl_rate{fam}", "{", "type", f"{typ};", "size", "65535;", "flags", "dynamic,timeout;",
                     "timeout", "1m;", "}"],
                T + [f"fl_conc{fam}", "{", "type", f"{typ};", "size", "65535;", "flags", "dynamic;", "}"],
                T + [f"flood_r{fam}", "{", "type", f"{typ};", "flags", "dynamic,timeout;", "timeout", f"{FLAG_MIN}m;",
                     "}"],
                T + [f"flood_c{fam}", "{", "type", f"{typ};", "flags", "dynamic,timeout;", "timeout", f"{FLAG_MIN}m;",
                     "}"],
                T + [f"fl_thr{fam}", "{", "type", f"{typ};", "size", "65535;", "flags", "dynamic,timeout;",
                     "timeout", "1m;", "}"]]
    return out


def rule_cmds(st: dict, enforce: bool) -> list[list[str]]:
    """Las reglas de `flood_in` para este modo y estos umbrales (la primera lleva el marcador)."""
    R = ["nft", "add", "rule", "inet", "arx", CHAIN]
    out = []
    for fam, ip in ((4, "ip"), (6, "ip6")):
        out.append(R + ["ct", "state", "new", ip, "saddr", "!=", f"@flood_ok{fam}", "update", f"@fl_rate{fam}",
                        "{", ip, "saddr", "limit", "rate", "over", f"{st['new_per_s']}/second", "burst",
                        str(st["burst"]), "packets", "}", "update", f"@flood_r{fam}", "{", ip, "saddr", "}"]
                   + (["comment", f'"{marker(st, enforce)}"'] if fam == 4 else []))
        out.append(R + ["ct", "state", "new", ip, "saddr", "!=", f"@flood_ok{fam}", "add", f"@fl_conc{fam}",
                        "{", ip, "saddr", "ct", "count", "over", str(st["concurrent"]), "}", "update",
                        f"@flood_c{fam}", "{", ip, "saddr", "}"])
        if enforce:
            out.append(R + [ip, "saddr", f"@flood_r{fam}", "ct", "state", "new", "update", f"@fl_thr{fam}",
                            "{", ip, "saddr", "limit", "rate", "over", f"{st['throttle_per_s']}/second", "burst",
                            str(st["throttle_per_s"] * 2), "packets", "}", "drop"])
            out.append(R + [ip, "saddr", f"@flood_c{fam}", "ct", "state", "new", "add", f"@fl_conc{fam}",
                            "{", ip, "saddr", "ct", "count", "over", str(st["concurrent"]), "}", "drop"])
    return out


def allow_nets(st: dict, extra=()) -> dict[int, list[str]]:
    """Lo que nunca se marca: redes privadas, `flood.allow` y las IP sueltas que se pasen (las del host, las de una
    sesión SSH autenticada)."""
    nets: dict[int, set[str]] = {4: set(PRIVATE[4]), 6: set(PRIVATE[6])}
    for a in list(st.get("allow") or []) + [str(x) for x in extra]:
        try:
            n = ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        nets[n.version].add(str(n))
    out = {}
    for fam, items in nets.items():   # nft no admite intervalos que se solapan en un set: se colapsan
        collapsed = ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in items)
        out[fam] = sorted(str(n) for n in collapsed)
    return out


_state: dict = {"allow_sig": None, "reported": {}, "netstat": None, "conntrack_at": 0.0, "ok": None,
                "reverted": set()}


def _reverted(ip: str) -> bool:
    """¿Deshiciste el freno de esta IP (arx unblock, deshacer)? Entonces el núcleo tampoco la frena: Arx no actúa solo
    sobre lo que revertiste, y el freno del núcleo es Arx actuando. Hasta que lo olvides (arx ai decisions --forget)."""
    try:
        from arx.ai import decisions, fingerprint
        return bool(decisions.reverted(fingerprint.of({"kind": "flood", "target": {"ip": ip}})))
    except Exception:  # noqa: BLE001 - sin poder saberlo, se frena como siempre
        return False


def ensure(enforce: bool, st: dict, extra_allow=(), listing: str | None = None, run=None) -> bool:
    """La cadena, sus sets y sus reglas, como deben estar para este modo. Barato si ya están: compara el marcador en el
    listado de la tabla (que el barrido ya lee una vez) y la firma de la lista blanca."""
    from arx.modules import response
    run = run or (lambda c: response._run_nft_cmds(c, own=True))   # la lista blanca no toca ningún bloqueo
    if listing is None:
        listing = response._table_listing()
    if not listing:
        return False
    cmds: list[list[str]] = []
    if "set fl_rate4 " not in listing:
        cmds += _sets_cmds()
    chain_present = f"chain {CHAIN} " in listing
    if not chain_present:
        cmds.append(["nft", "add", "chain", "inet", "arx", CHAIN])
    for hook in ("input", "forward"):
        if f"jump {CHAIN}" not in response._nft_chain(listing, hook):
            cmds.append(["nft", "add", "rule", "inet", "arx", hook, "jump", CHAIN])
    if marker(st, enforce) not in listing:
        if chain_present:
            cmds.append(["nft", "flush", "chain", "inet", "arx", CHAIN])
        cmds += rule_cmds(st, enforce)
    nets = allow_nets(st, extra_allow)
    sig = repr(nets)
    if sig != _state["allow_sig"] or cmds:
        for fam, items in nets.items():
            cmds.append(["nft", "flush", "set", "inet", "arx", f"flood_ok{fam}"])
            if items:
                cmds.append(["nft", "add", "element", "inet", "arx", f"flood_ok{fam}", "{", ", ".join(items), "}"])
    if not cmds:
        return True
    ok = run(cmds)
    _state["allow_sig"] = sig if ok else None
    _state["ok"] = ok
    return ok


def _key_ip(key: bytes | None) -> str | None:
    try:
        return str(ipaddress.ip_address(key)) if key and len(key) in (4, 16) else None
    except ValueError:
        return None


def flagged(read=None) -> list[tuple[str, str]]:
    """(ip, «rate»|«concurrent») de lo que el núcleo tiene marcado ahora."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    out = []
    for what, base in (("rate", "flood_r"), ("concurrent", "flood_c")):
        for fam in (4, 6):
            els = read(f"{base}{fam}")
            if not isinstance(els, list):
                continue
            for e in els[:4096]:
                ip = _key_ip(e.get("key"))
                if ip:
                    out.append((ip, what))
    return out


def _unmark(ips) -> None:
    from arx.modules import response
    cmds = []
    for ip in ips:
        try:
            fam = ipaddress.ip_address(ip).version
        except ValueError:
            continue
        cmds += [["nft", "delete", "element", "inet", "arx", f"{base}{fam}", "{", ip, "}"]
                 for base in ("flood_r", "flood_c")]
    for c in cmds:   # una que ya no estaba no impide quitar las demás
        response._run_nft_cmds([c])


def _fresh(key: str, now: float) -> bool:
    rep = _state["reported"]
    if now - rep.get(key, -1e18) < REPORT_AGAIN_S:
        return False
    rep[key] = now
    if len(rep) > 20000:
        for k in sorted(rep, key=rep.get)[:10000]:
            rep.pop(k, None)
    return True


def _source_finding(ip: str, what: str, st: dict, enforce: bool) -> dict:
    detail = tr("{ip} opened new connections faster than {n}/s", ip=ip, n=st["new_per_s"]) if what == "rate" else \
        tr("{ip} held more than {n} connections open at once", ip=ip, n=st["concurrent"])
    if enforce:
        detail += tr(": the kernel throttles it to {t} new connections per second (no more than {c} open) until "
                     "{m} min after it stops", t=st["throttle_per_s"], c=st["concurrent"], m=FLAG_MIN)
    return {"sev": "med", "kind": "flood", "detail": detail,
            "why": tr("one source flooding the server: throttling only that source keeps everyone else served; "
                      "whoever shares its address still gets in, slowly"),
            "target": {"ip": ip, "what": what, "throttled": bool(enforce)},
            "fp_key": f"flood|{what}|{ip}"}


# ── SYN y conntrack ──────────────────────────────────────────────────────────
NETSTAT = "/proc/net/netstat"
SYN_MIN = 500                       # SYN cookies (o SYN tirados) por barrido para llamarlo inundación
CONNTRACK_FULL = 0.9


def tcpext(path: str = NETSTAT) -> dict[str, int]:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            lines = textlines(f.read())
    except OSError:
        return {}
    for i in range(0, len(lines) - 1):
        if lines[i].startswith("TcpExt:") and lines[i + 1].startswith("TcpExt:"):
            names, vals = lines[i].split()[1:], lines[i + 1].split()[1:]
            out = {}
            for n, v in zip(names, vals):
                try:
                    out[n] = int(v)
                except ValueError:
                    continue
            return out
    return {}


def _read_int(path: str) -> int | None:
    try:
        with open(path, newline="\n") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def kernel_pressure(now: float, netstat: str = NETSTAT, proc_sys: str = "/proc/sys") -> list[dict]:
    out = []
    ext = tcpext(netstat)
    prev, _state["netstat"] = _state["netstat"], ext
    if prev and ext:
        cookies = ext.get("SyncookiesSent", 0) - prev.get("SyncookiesSent", 0)
        qdrop = ext.get("TCPReqQFullDrop", 0) - prev.get("TCPReqQFullDrop", 0)
        on = _read_int(os.path.join(proc_sys, "net/ipv4/tcp_syncookies"))
        if qdrop >= SYN_MIN and on == 0 and _fresh("flood|syn|off", now):
            out.append({"sev": "high", "kind": "flood",
                        "detail": tr("SYN flood with SYN cookies off: the kernel dropped {n} connection attempts "
                                     "since the last sweep, legitimate ones among them", n=qdrop),
                        "why": tr("SYN cookies let the kernel answer a SYN flood without filling its queue; with them "
                                  "off, the flood shuts everyone out"),
                        "target": {"what": "syn", "syncookies": 0}, "fp_key": "flood|syn|off"})
        elif cookies >= SYN_MIN and _fresh("flood|syn", now):
            out.append({"sev": "med", "kind": "flood",
                        "detail": tr("SYN flood: the kernel answered {n} SYN cookies since the last sweep and keeps "
                                     "serving", n=cookies),
                        "why": tr("spoofed sources cannot be throttled one by one; SYN cookies already absorb it"),
                        "target": {"what": "syn_absorbed"}, "fp_key": "flood|syn"})
    count = _read_int(os.path.join(proc_sys, "net/netfilter/nf_conntrack_count"))
    cap = _read_int(os.path.join(proc_sys, "net/netfilter/nf_conntrack_max"))
    if count is not None and cap and count >= CONNTRACK_FULL * cap and _fresh("flood|conntrack", now):
        out.append({"sev": "high", "kind": "flood",
                    "detail": tr("the connection tracking table is almost full ({n} of {m}): the kernel starts "
                                 "dropping new connections", n=count, m=cap),
                    "why": tr("a flood of connections fills it; if it is real traffic, raise it:  sysctl -w "
                              "net.netfilter.nf_conntrack_max={m2}", m2=cap * 2),
                    "target": {"what": "conntrack", "count": count, "max": cap}, "fp_key": "flood|conntrack"})
    return out


# ── capa 7: los registros del servidor web ───────────────────────────────────
_REQ_RE = re.compile(r'^([0-9a-fA-F.:]{2,45}) \S+ \S{1,64} \[([^\]]{1,64})\] "[A-Z]{3,10} (\S{1,512})[^"]{0,64}" '
                     r'(\d{3}) ')
_LOG_TIME = re.compile(r"^(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"), 1)}
CLOCK_SKEW_S = 300


def _log_time(text: str) -> float | None:
    """La hora de la línea (`09/Dec/2026:17:00:00 +0000`), sin depender del idioma del sistema."""
    m = _LOG_TIME.match(text)
    if not m or m.group(2) not in _MONTHS:
        return None
    from datetime import datetime, timedelta, timezone
    try:
        off = timedelta(hours=int(m.group(8)), minutes=int(m.group(9))) * (1 if m.group(7) == "+" else -1)
        dt = datetime(int(m.group(3)), _MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                      int(m.group(6)), tzinfo=timezone(off))
    except ValueError:
        return None
    return dt.timestamp()
HTTP_WINDOW_S = 60
HTTP_MIN_SPAN_S = 15
HTTP_IPS_MAX = 20000
PATHS_MAX = 32
_http: dict[str, dict] = {}


def http_line(line: str, now: float | None = None) -> None:
    """Una línea del registro de acceso (nginx/apache, formato común o combinado): cuenta por IP."""
    m = _REQ_RE.match(line)
    if not m:
        return
    now = time.time() if now is None else now
    ip, path, status = m.group(1), m.group(3).split("?", 1)[0], m.group(4)
    # la hora de la LÍNEA, no la del barrido (revisión de código: tras reiniciar el guardián, 10 min de registro
    # llegaban de golpe y un monitor a 1 req/s parecía una inundación). Lo que ya pasó de la ventana no cuenta
    t = _log_time(m.group(2))
    if t is None or t > now + CLOCK_SKEW_S:
        t = now
    elif now - t > HTTP_WINDOW_S:
        return
    w = _http.get(ip)
    if w is None or t - w["t0"] > HTTP_WINDOW_S:
        if w is None and len(_http) >= HTTP_IPS_MAX:
            for k in sorted(_http, key=lambda k: _http[k]["t0"])[:HTTP_IPS_MAX // 2]:
                _http.pop(k, None)
        w = _http[ip] = {"t0": t, "n": 0, "err": 0, "paths": Counter()}
    w["n"] += 1
    w["err"] += status[0] in "45"
    if path in w["paths"] or len(w["paths"]) < PATHS_MAX:
        w["paths"][path] += 1


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return False
    return a.is_global


def _peers() -> set[str]:
    from arx.modules import recon
    try:
        return {str(c.get("remote_ip") or "").removeprefix("::ffff:") for c in recon.collect_connections()}
    except Exception:  # noqa: BLE001 - sin poder confirmar, no se frena a nadie
        return set()


def http_findings(st: dict, now: float | None = None, allowed=(), peers=None) -> list[dict]:
    now = time.time() if now is None else now
    out = []
    allow = [ipaddress.ip_network(a, strict=False) for a in allowed]
    for ip, w in list(_http.items()):
        span = now - w["t0"]
        if span > 2 * HTTP_WINDOW_S:
            _http.pop(ip, None)
            continue
        rps = w["n"] / max(HTTP_MIN_SPAN_S, min(span, HTTP_WINDOW_S))
        if rps < st["http_rps"] or not _public(ip):
            continue
        try:
            addr = ipaddress.ip_address(ip.removeprefix("::ffff:"))
        except ValueError:
            continue
        if any(addr in n for n in allow if n.version == addr.version):
            continue
        top, top_n = w["paths"].most_common(1)[0] if w["paths"] else ("?", 0)
        shaped = top_n >= 0.6 * w["n"] or w["err"] >= 0.5 * w["n"]
        if peers is None:
            peers = _peers()
        confirmed = ip.removeprefix("::ffff:") in peers
        act = shaped and confirmed
        if not _fresh(f"flood|http|{ip}", now):
            continue
        detail = tr("{ip} sent {r} web requests per second ({top}: {p} %, errors: {e} %)", ip=ip, r=round(rps),
                    top=top[:120], p=round(100 * top_n / max(1, w["n"])), e=round(100 * w["err"] / max(1, w["n"])))
        out.append({"sev": "high" if act else "low", "kind": "flood",
                    "detail": detail + ("" if act else tr(" — not throttled: ") + (
                        tr("varied pages without errors look like a crawler or a proxy") if not shaped else
                        tr("the kernel does not see a connection from that address (a forged header?)"))),
                    "why": tr("an HTTP flood hammers one page or keeps failing; throttling that source keeps the "
                              "site up for everyone else"),
                    "target": {"ip": ip, "what": "http", "rps": round(rps), "shaped": shaped,
                               **({} if confirmed else {"unverified": True})},
                    "fp_key": f"flood|http|{ip}"})
    return out


def sweep(enforce: bool, cfg: dict | None, now: float | None = None) -> list[dict]:
    """Lo que el barrido mira: monta (o ajusta) las reglas, lee lo marcado, la presión del núcleo y la capa 7."""
    from arx.modules import recon, response
    st = settings(cfg)
    if not st["enabled"]:
        return []
    now = time.time() if now is None else now
    extra = set()
    try:
        extra = set(recon.local_ips()) | response.ssh_session_peers()
    except Exception:  # noqa: BLE001 - sin poder saberlo, solo las redes privadas y flood.allow
        pass
    for item in response._out_of_bounds(cfg or {}):   # lo que marcaste como intocable, tampoco (las IP; no los puertos)
        if not any(c in item for c in ".:"):
            continue
        try:
            extra.add(str(ipaddress.ip_network(item, strict=False)))
        except ValueError:
            continue
    out: list[dict] = []
    _state["reverted"] = {ip for ip in _state["reverted"] if _reverted(ip)}   # lo que olvidaste vuelve a frenarse
    if response._is_linux_root() and response._nft_available():
        marks = flagged() if ensure(enforce, st, extra | _state["reverted"]) else []
        undone = {ip for ip, _w in marks if ip not in _state["reverted"] and _reverted(ip)}
        if undone:   # lo deshiciste tú: fuera de los sets y a la lista blanca, ya
            _state["reverted"] |= undone
            ensure(enforce, st, extra | _state["reverted"])
            _unmark(undone)
        for ip, what in marks:
            if ip in extra or ip in _state["reverted"] or not _fresh(f"flood|{what}|{ip}", now):
                continue
            out.append(_source_finding(ip, what, st, enforce))
    out += kernel_pressure(now)
    out += http_findings(st, now, allowed=[*st["allow"], *sorted(extra)])
    return out
