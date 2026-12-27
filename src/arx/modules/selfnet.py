"""Arx · selfnet — las direcciones que Arx nunca bloquea ni corta, y por qué (revisión 0.1.2: 03-H2, H5, H6, H14; 07-#4).

Lo que llega a la respuesta como «IP del atacante» puede elegirlo el atacante: un SYN con origen falsificado (12 bastan
para un «escaneo»), una línea en un script que Arx lee como C2, una sesión forjada en utmp. Hasta la 0.1.1.1, lo único
intocable eran las IPv4 propias y la sesión del operador; un atacante podía hacer que Arx bloqueara el DNS, Telegram,
el proveedor de IA, la red de Arx o el espejo de paquetes, y dejarlo sin alertas, sin IA y sin actualizaciones antes
del ataque de verdad. Aquí vive, en un solo sitio, todo lo que nunca recibe un bloqueo ni un corte automático:

  · las direcciones del propio host, IPv4 e IPv6 (`/proc/net/fib_trie` y `/proc/net/if_inet6`);
  · las pasarelas por defecto (`/proc/net/route`, `/proc/net/ipv6_route`);
  · los resolvers de DNS (`/etc/resolv.conf` y los de systemd-resolved, `/run/systemd/resolve/resolv.conf`);
  · los destinos que el propio Arx necesita: Telegram y el webhook, los proveedores de IA configurados, los testigos,
    la red de Arx (relevo, paneles, vacunas, telemetría), la licencia, los exportadores y los espejos de paquetes
    configurados (apt y dnf/yum). Se resuelven en segundo plano al arrancar y cada hora, con cota (nombres, direcciones
    por nombre y tiempo total), y cada dirección vista sigue siendo intocable 24 h después de la última vez que se vio
    (un CDN rota sus IP). Lo resuelto se guarda: tras un reinicio no se empieza de cero.

Y `canon`: la forma única de una IP para comparar y para elegir el set de nftables. Un socket AF_INET6 de doble pila
(sshd activado por socket en Ubuntu ≥ 22.10) muestra la IPv4 del cliente como `::ffff:a.b.c.d` (03-H6): sin
normalizar, la sesión del administrador no casaba con nada y un C2 por IPv6 mapeada se «cortaba» en una regla `ip6`
que en el cable nunca casa.

API para otras pistas: `canon(ip)`, `untouchable(ip) -> motivo | None`, `addresses() -> {ip: motivo}`,
`refresh(cfg)`.
"""
from __future__ import annotations

import glob
import ipaddress
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict

from arx import config
from arx.i18n import tr
from arx.textio import textlines

REFRESH_S = 3600            # cada cuánto se vuelven a resolver los destinos de Arx
KEEP_S = 24 * 3600          # una IP vista para un destino sigue intocable este tiempo tras la última vez
MAX_HOSTS = 64              # nombres que se resuelven como mucho
MAX_ADDRS_PER_HOST = 8      # direcciones por nombre por resolución (y el doble guardadas): un DNS que contesta cientos
                            # no llena lo intocable (verificación S-N4)
MAX_ADDRS = 1024            # direcciones dinámicas en total como mucho
RESOLVE_BUDGET_S = 30.0     # tiempo total de una resolución (un DNS caído no la alarga más)
STATIC_TTL_S = 30.0         # lo leído de /proc y de resolv.conf vale esto (se consulta en cada decisión)
RESOLV_FILES = ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf")
APT_SOURCES = ("/etc/apt/sources.list", "/etc/apt/sources.list.d/*.list", "/etc/apt/sources.list.d/*.sources")
YUM_REPOS = ("/etc/yum.repos.d/*.repo", "/etc/dnf/repos.d/*.repo", "/etc/distro.repos.d/*.repo", "/usr/share/dnf5/repos.d/*.repo",
             "/etc/dnf/repos.override.d/*.repo", "/usr/share/dnf5/repos.override.d/*.repo")
DNF_VARS = ("/etc/dnf/vars", "/etc/yum/vars", "/usr/share/dnf5/vars.d")   # $awsregion, $awsdomain… (Amazon Linux 2023)
FIRST_BUDGET_S = 8.0   # la primera resolución de una instalación nueva, esperando (revisión S8)
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]]+", re.I)
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}\.?$")

_lock = threading.Lock()
_static: dict = {"at": None, "v": {}}
_dynamic: dict = {"sig": None, "v": {}}
_worker: dict = {"thread": None, "kicked": None}


# ── forma canónica ───────────────────────────────────────────────────────────
def canon(ip) -> str | None:
    """La forma única de una dirección: IPv6 comprimida y sin zona, y una IPv4 mapeada (`::ffff:a.b.c.d`) como IPv4.
    None si no es una IP."""
    raw = str(ip or "").strip().strip("[]")
    raw = raw.split("%", 1)[0]
    try:
        a = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return str(a)


def family(ip) -> int | None:
    """4 o 6, ya normalizada (una IPv4 mapeada es familia 4: así va al set `…4` de nftables)."""
    c = canon(ip)
    return None if c is None else ipaddress.ip_address(c).version


# ── lo del propio host ───────────────────────────────────────────────────────
def resolvers(paths=None) -> set[str]:
    """Los servidores DNS de `nameserver` en los resolv.conf (el de systemd-resolved lista los de verdad; el de
    /etc suele apuntar a su stub 127.0.0.53, que ya es una dirección propia)."""
    out: set[str] = set()
    for p in RESOLV_FILES if paths is None else paths:
        try:
            with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = textlines(f.read(65536))
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and (c := canon(parts[1])):
                out.add(c)
    return out


def _static_now() -> dict[str, str]:
    from arx.modules import recon
    out: dict[str, str] = {}
    for ip in recon.default_gateways():
        if (c := canon(ip)):
            out.setdefault(c, "gateway")
    for ip in resolvers():
        if (c := canon(ip)):
            out.setdefault(c, "resolver")
    for ip in recon.local_ips():          # lo propio manda sobre lo demás (es el motivo más claro)
        if (c := canon(ip)):
            out[c] = "own"
    return out


def _sources() -> tuple:
    from arx.modules import recon
    return recon.local_ips, recon.default_gateways, RESOLV_FILES


def static() -> dict[str, str]:
    """{ip: «own» | «gateway» | «resolver»}, releído como mucho cada STATIC_TTL_S (y siempre que cambien las fuentes:
    quien las sustituye, como las pruebas, no hereda lo leído con las anteriores)."""
    now, src = time.monotonic(), _sources()
    with _lock:
        at, old = _static["at"], _static.get("src")
        if at is not None and 0 <= now - at < STATIC_TTL_S and old is not None \
                and all(a is b for a, b in zip(old, src)):
            return dict(_static["v"])
    v = _static_now()
    with _lock:
        _static.update(at=now, v=v, src=src)
    return dict(v)


def clear_cache() -> None:
    with _lock:
        _static.update(at=None, v={}, src=None)
        _dynamic.update(sig=None, v={})
        _worker["kicked"] = None
        _worker["first"] = False


# ── los destinos del propio Arx ──────────────────────────────────────────────
def _host_of(url: str) -> str | None:
    try:
        host = urllib.parse.urlsplit(str(url).strip()).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.strip().rstrip(".").lower()
    if canon(host):
        return host
    return host if _HOST_RE.match(host) and len(host) <= 253 else None


def _mirror_urls() -> list[str]:
    """Las URL de los repositorios de paquetes configurados (apt y dnf/yum)."""
    urls: list[str] = []
    for pattern in APT_SOURCES + YUM_REPOS:
        for path in sorted(glob.glob(pattern))[:64]:
            try:
                with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                    text = f.read(256 * 1024)
            except OSError:
                continue
            for line in textlines(text):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                low = s.lower()
                if path.endswith((".list",)) or os.path.basename(path) == "sources.list":
                    if not low.startswith(("deb ", "deb-src ")):
                        continue
                elif path.endswith(".sources"):
                    if not low.startswith("uris:"):
                        continue
                elif not low.startswith(("baseurl", "mirrorlist", "metalink")):
                    continue
                found = _URL_RE.findall(_dnf_vars(s)) if path.endswith(".repo") else _URL_RE.findall(s)
                # revisión O10: `mirror+file:///etc/apt/mirrors/debian.list` (imágenes cloud de Debian 12/13): los
                # espejos de verdad están en ese fichero, una URL por línea
                for m in re.findall(r"\bmirror\+file://(/[^\s\"']+)", s)[:8]:
                    found += _mirror_file(m)
                urls += found
    return urls


def _mirror_file(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(64 * 1024)
    except OSError:
        return []
    return [u for line in textlines(text) if not line.lstrip().startswith("#") for u in _URL_RE.findall(line)][:32]


def _dnf_vars(text: str) -> str:
    """Las variables de dnf/yum de una URL ($awsregion, ${awsdomain}…) con su valor de /etc/dnf/vars; lo que quede sin
    valor deja la URL inservible (y se descarta: un nombre con `$` no es un nombre)."""
    if "$" not in text:
        return text
    values: dict[str, str] = {}
    for d in DNF_VARS:
        for p in glob.glob(os.path.join(d, "*"))[:64]:
            try:
                with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                    v = textlines(f.read(256).strip())
            except OSError:
                continue
            if v and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", v[0]):
                values.setdefault(os.path.basename(p), v[0])
    return re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: values.get(m.group(1), m.group(0)), text)


def system_egress_hosts() -> dict[str, str]:
    """{servidor: para qué}: los espejos de paquetes configurados y el proxy que declara el sistema (/etc/environment y
    DefaultEnvironment de systemd; no_proxy no). Lo que aprende la base (egress_hosts)."""
    out: dict[str, str] = {}
    for url in _mirror_urls():
        if (h := _host_of(url)):
            out.setdefault(h, "package mirror")
    try:
        from arx import runcmd
        for name, value in runcmd.system_proxy().items():
            if not name.lower().startswith("no_") and (h := _host_of(value if "://" in value else f"http://{value}")):
                out.setdefault(h, "proxy")
    except Exception as _err:  # noqa: BLE001 - sin poder leer lo del sistema, los espejos (y se cuenta)
        from arx.modules import vitals
        vitals.swallowed("selfnet.system_egress_hosts", _err)
    return out


_egress_known: dict = {"hosts": None, "silent_told": False}


def sealed_egress() -> set[str]:
    """M1: los servidores de salida del sistema que Arx nunca corta: los que tiene el gate en su estado sellado (la
    siembra única y los que aceptó una cuenta), nunca los de un fichero que root escribe sin cuenta (ni baseline.json).
    La primera vez, el guardián le pide al gate la siembra (los de ahora) y la dice. Con el gate callado, solo los que
    ya tenía en memoria este guardián, y se dice una vez."""
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}, timeout=5.0)
    if isinstance(st, dict) and isinstance(st.get("egress_hosts"), list):
        if st.get("egress_seeded") is None:
            r = selfprotect.ask_gate({"op": "egress_seed"}, timeout=5.0)
            if isinstance(r, dict) and r.get("ok"):
                st = {**st, "egress_hosts": r.get("egress_hosts") or [], "egress_seeded": r.get("egress_seeded")}
                if r.get("new"):
                    _say_seeded((r.get("egress_seeded") or {}).get("hosts") or [],
                                bool((r.get("egress_seeded") or {}).get("unconfirmed")))
                    from arx.modules import baseline
                    baseline.seed_egress()   # y la base los aprende, para que uno nuevo sea un desvío
        _egress_known.update(hosts={h for h in st["egress_hosts"] if isinstance(h, str)}, silent_told=False)
        return set(_egress_known["hosts"])
    if not _egress_known["silent_told"]:
        _egress_known["silent_told"] = True
        print(tr("▸ selfnet: Arx's gate did not answer: of the package mirrors and proxies the system declares, only "
                 "the ones this guardian already knew stay among the destinations Arx never cuts"), flush=True)
    return set(_egress_known["hosts"] or ())


def accept_egress(host: str | None) -> tuple[bool, str]:
    """arx accept: ese servidor de salida (o, sin él, la siembra dada por vista), con el pase de una cuenta para esa
    orden exacta (accept egress HOST, accept egress seen), al gate. (hecho, lo que se dice)"""
    from arx import accounts
    from arx.modules import selfprotect
    what = host or "seen"
    creds = accounts.authorize_creds("decide", f"accept egress {what}")
    if creds is None:
        return False, tr("nothing was changed")
    req = {"op": "egress_accept", **({"host": host} if host else {"seen": True})}
    req.update(creds.gate)
    r = selfprotect.ask_gate(req, timeout=10.0)
    if not isinstance(r, dict) or not r.get("ok"):
        why = (r or {}).get("why") if isinstance(r, dict) else None
        return False, tr("Arx's gate did not take it ({why}): nothing was changed", why=why or tr("no answer"))
    _egress_known["hosts"] = set(r.get("egress_hosts") or ())
    return True, (tr("✓ {host} is among the destinations Arx never cuts.", host=host) if host
                  else tr("✓ Seen: the list stays as it is (arx status no longer shows it)."))


def seeded_text() -> str | None:
    """La línea de arx status de la siembra única, hasta que una cuenta la dé por vista (arx accept --egress-seen)."""
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}, timeout=3.0)
    seeded = st.get("egress_seeded") if isinstance(st, dict) else None
    if not isinstance(seeded, dict) or seeded.get("seen") or not seeded.get("hosts"):
        return None
    if seeded.get("unconfirmed"):
        return tr("  ⚠ egress       unconfirmed (Arx's gate started without its sealed state), and Arx may cut them: "
                  "{hosts}. If they are yours:  arx accept --egress-seen", hosts=", ".join(seeded["hosts"]))
    return tr("  ⓘ egress       Arx took as its own the package mirrors and proxies the system declared when it was "
              "updated: {hosts}. If they are yours:  arx accept --egress-seen", hosts=", ".join(seeded["hosts"]))


def _say_seeded(hosts: list, unconfirmed: bool = False) -> None:
    """La siembra única, dicha: en el registro sellado (info) y, hasta que una cuenta la dé por vista, en arx status. Sin
    confirmar (el gate arrancó sin su estado sellado), alto: no son intocables hasta que una cuenta la confirme."""
    from arx.modules import response
    shown = ", ".join(hosts) or tr("none")
    if unconfirmed:
        response.record({"kind": "egress_unconfirmed", "sev": "high", "hosts": list(hosts),
                         "detail": tr("Arx's gate started without its sealed state: the package mirrors and proxies the "
                                      "system declares now are unconfirmed, and Arx may cut them, until an account "
                                      "confirms them (arx accept --egress-seen): {hosts}", hosts=shown)})
        return
    response.record({"kind": "egress_seeded", "sev": "info", "hosts": list(hosts),
                     "detail": tr("Arx took as its own the package mirrors and proxies the system declared when it "
                                  "was updated: {hosts}", hosts=shown)})


def hosts(cfg: dict | None = None) -> dict[str, str]:
    """{nombre o IP: para qué lo usa Arx} de todo lo que Arx necesita alcanzar, según su configuración."""
    cfg = cfg if isinstance(cfg, dict) else (config.load_config() or {})
    found: list[tuple[str, str]] = []

    def add(url, what: str) -> None:
        if isinstance(url, str) and url and (h := _host_of(url)):
            found.append((h, what))

    n = cfg.get("notify") if isinstance(cfg.get("notify"), dict) else {}
    if n.get("telegram_chat_id") or n.get("telegram_api") or "telegram" in (n.get("channels") or []):
        add(n.get("telegram_api") or "https://api.telegram.org", "Telegram")
    add(n.get("webhook_url"), "webhook")
    try:
        from arx import engine
        for prov in (cfg.get("providers") or {}):
            if prov == "anthropic":
                add(engine.ANTHROPIC_URL, "AI provider")
            elif prov == "local":
                add(str(cfg.get("local_url") or engine.LOCAL_DEFAULT_URL), "AI provider")
            else:
                add(engine.OPENAI_LIKE.get(prov), "AI provider")
    except Exception:  # noqa: BLE001 - sin el motor, sin sus destinos
        pass
    w = cfg.get("witness") if isinstance(cfg.get("witness"), dict) else {}
    for t in w.get("targets") or []:
        if isinstance(t, dict):
            add(t.get("url"), "witness")
    add(w.get("deadman_url"), "witness")
    add(w.get("deadman_fail_url"), "witness")
    try:
        from arx import telemetry
        from arx.modules import peers, vaccines
        st = peers.settings(cfg)
        add(st.get("worker"), "Arx network")
        add(st.get("panels_url"), "Arx network")
        add(cfg.get("vaccine_feed_url") or vaccines.FEED_URL, "Arx network")
        add(cfg.get("vaccine_decoy_url") or vaccines.DECOY_FEED_URL, "Arx network")
        add(vaccines.NETWORK_FEED_URL, "Arx network")
        add(telemetry.ENDPOINT, "Arx network")
    except Exception:  # noqa: BLE001
        pass
    try:
        from arx import license as lic
        add(lic._env().get("base"), "license")
    except Exception:  # noqa: BLE001
        pass
    exp = cfg.get("export") if isinstance(cfg.get("export"), dict) else {}
    # solo lo de la configuración en vigor (con cuentas, la que avala el gate): lo intocable nunca sale de un fichero que
    # root escribe sin cuenta (secrets.json, /etc/environment, DefaultEnvironment), que lo volvería una lista de permitidos
    for sink in (s for s in exp.get("sinks") or [] if isinstance(s, dict)):
        for key in ("url", "endpoint", "proxy", "lapi"):
            add(sink.get(key), "export")
        for key in ("url_host", "proxy_host"):          # el servidor de lo que guarda secrets.json, avalado aquí
            if isinstance(sink.get(key), str):
                add(f"https://{sink[key]}", "export")
        if isinstance(sink.get("host"), str):
            add(f"tcp://{sink['host']}", "export")
    # el proxy de las conexiones de Arx (network.proxy, con cuenta): cortarlo deja a Arx sin alertas, sin IA y sin red
    net = cfg.get("network") if isinstance(cfg.get("network"), dict) else {}
    add(net.get("proxy"), "proxy")
    cs = cfg.get("crowdsec") if isinstance(cfg.get("crowdsec"), dict) else {}
    add(cs.get("lapi"), "export")
    # los espejos de paquetes y el proxy que declara el sistema: ficheros que root escribe sin cuenta, así que solo los
    # que ya estaban al sellar la base, o que se aceptaron después (arx accept)
    known = sealed_egress()
    for h, what in system_egress_hosts().items():
        if h in known:
            found.append((h, what))
    out: dict[str, str] = {}
    for h, what in found:
        if h not in out and len(out) < MAX_HOSTS:
            out[h] = what
    return out


def _resolve(host: str) -> list[str]:
    if (c := canon(host)):
        return [c]
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    out: list[str] = []
    for info in infos:
        c = canon(info[4][0])
        if c and c not in out:
            out.append(c)
        if len(out) >= MAX_ADDRS_PER_HOST:
            break
    return out


def _state_path():
    return config.state_dir() / "selfnet.json"


def _load_state() -> dict:
    st = config.read_json(_state_path(), {})
    if not isinstance(st, dict) or not isinstance(st.get("hosts"), dict):
        return {"at": 0, "hosts": {}}
    return st


def refresh(cfg: dict | None = None, wait: bool = False, resolver=None, now: float | None = None,
            budget: float | None = None) -> bool:
    """Vuelve a resolver los destinos de Arx. En segundo plano (un hilo, nunca dos a la vez) salvo con `wait`.
    `resolver(host) -> [ip]` para las pruebas. Devuelve si se lanzó (o, con `wait`, si terminó)."""
    with _lock:
        t = _worker.get("thread")
        if t is not None and t.is_alive():
            return False
        _worker["kicked"] = time.monotonic()

    def run() -> None:
        try:
            _refresh_now(cfg, resolver or _resolve, time.time() if now is None else now, budget)
        except Exception:  # noqa: BLE001 - resolver nunca tumba al guardián
            pass

    if wait:
        run()
        return True
    th = threading.Thread(target=run, name="arx-selfnet", daemon=True)
    with _lock:
        _worker["thread"] = th
    th.start()
    return True


def _refresh_now(cfg: dict | None, resolver, now: float, budget: float | None = None) -> None:
    names = hosts(cfg)
    deadline = time.monotonic() + (RESOLVE_BUDGET_S if budget is None else budget)
    st = _load_state()
    old = st.get("hosts") or {}
    old_n = st.get("seen") if isinstance(st.get("seen"), dict) else {}
    fresh: dict[str, dict[str, float]] = {}
    seen: dict[str, dict[str, int]] = {}
    for host in names:
        prev = {ip: float(t) for ip, t in (old.get(host) or {}).items()
                if canon(ip) and isinstance(t, (int, float)) and now - float(t) < KEEP_S}
        counts = {ip: int(n) for ip, n in (old_n.get(host) or {}).items() if ip in prev and isinstance(n, int)}
        got = resolver(host) if time.monotonic() < deadline else []
        for ip in got[:MAX_ADDRS_PER_HOST]:
            if (c := canon(ip)):
                prev[c] = now
                counts[c] = min(counts.get(c, 0) + 1, 1000)   # en cuántas resoluciones ha salido (S-N4)
        if prev:
            keep = sorted(prev.items(), key=lambda kv: -kv[1])[:MAX_ADDRS_PER_HOST * 2]
            fresh[host] = dict(keep)
            seen[host] = {ip: counts.get(ip, 1) for ip, _t in keep}
    total, bounded = 0, {}
    for host, ips in fresh.items():
        if total >= MAX_ADDRS:
            break
        room = list(ips.items())[:MAX_ADDRS - total]
        bounded[host] = dict(room)
        total += len(room)
    config.write_json(_state_path(), {"at": now, "hosts": bounded, "labels": {h: names[h] for h in bounded},
                                      "seen": {h: seen.get(h, {}) for h in bounded}})
    with _lock:
        _dynamic.update(sig=None)


def destinations(kick: bool = True, now: float | None = None) -> dict[str, str]:
    """{ip: «destino de Arx: <para qué> (<nombre>)»} de lo resuelto (y vigente). Si lo guardado es viejo, pide otra
    resolución en segundo plano y contesta con lo que hay."""
    now = time.time() if now is None else now
    try:
        sig = os.stat(_state_path()).st_mtime_ns
    except OSError:
        sig = None
        # revisión S8: en una instalación nueva no hay nada resuelto: la primera vez se espera (acotada), para que lo
        # que Arx necesita sea intocable desde la primera decisión y no desde la primera hora
        if kick and not _worker.get("first") and _may_resolve():
            _worker["first"] = True
            # en un hilo con plazo: getaddrinfo no tiene timeout, y un DNS caído no puede retener la primera decisión
            # ni el arranque del servicio (verificación O-N5)
            refresh(budget=FIRST_BUDGET_S)
            th = _worker.get("thread")   # el que se acaba de lanzar o el que ya estaba resolviendo
            if th is not None and th.is_alive():
                th.join(FIRST_BUDGET_S)
            try:
                sig = os.stat(_state_path()).st_mtime_ns
            except OSError:
                sig = None
    with _lock:
        hit = _dynamic["v"] if _dynamic["sig"] == sig and sig is not None else None
    st = None
    if hit is None:
        st = _load_state()
        labels = st.get("labels") or {}
        v: dict[str, str] = {}
        for host, ips in (st.get("hosts") or {}).items():
            for ip, t in (ips or {}).items():
                c = canon(ip)
                if c and isinstance(t, (int, float)) and now - float(t) < KEEP_S and c not in v:
                    v[c] = f"{labels.get(host) or 'Arx'}|{host}"
        with _lock:
            _dynamic.update(sig=sig, v=v, at=float((st or {}).get("at") or 0))
        hit = v
    if kick:
        at = float(_dynamic.get("at") or 0)
        with _lock:
            kicked = _worker.get("kicked")
        recent = kicked is not None and 0 <= time.monotonic() - kicked < REFRESH_S
        if (now - at >= REFRESH_S or at > now + 60) and not recent and _may_resolve():
            refresh()
    return dict(hit)


def _may_resolve() -> bool:
    """Solo el servicio (root en Linux) resuelve en segundo plano: una orden de la terminal lee lo guardado."""
    import sys
    return sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


# ── la consulta ──────────────────────────────────────────────────────────────
def _reason(kind: str) -> str:
    if kind == "own":
        return tr("an address of this host")
    if kind == "gateway":
        return tr("a default gateway of this host")
    if kind == "resolver":
        return tr("a DNS resolver of this host")
    what, _, host = kind.partition("|")
    labels = {"Telegram": "Telegram", "webhook": tr("alert webhook"), "AI provider": tr("AI provider"),
              "witness": tr("external witness"), "Arx network": tr("Arx network"), "license": tr("license"),
              "export": tr("event export"), "package mirror": tr("package mirror"),
              "proxy": tr("proxy of Arx's connections")}
    return tr("a destination Arx itself needs ({what}: {host})", what=labels.get(what, what), host=host)


def addresses() -> dict[str, str]:
    """{ip canónica: motivo} de todo lo intocable ahora."""
    out = {ip: _reason(k) for ip, k in destinations().items()}
    out.update({ip: _reason(k) for ip, k in static().items()})
    return out


def untouchable(ip, min_seen: int = 1) -> str | None:
    """Por qué esta dirección no recibe nunca un bloqueo ni un corte automático, o None si sí puede. `min_seen`: para un
    destino de Arx, en cuántas resoluciones tiene que haber salido (para LEVANTAR un bloqueo ya puesto se piden dos: una
    respuesta de DNS falsificada no basta, verificación S-N4)."""
    c = canon(ip)
    if c is None:
        return None
    k = static().get(c)
    if k:
        return _reason(k)
    k = destinations().get(c)
    if k and min_seen > 1 and resolutions(c) < min_seen:
        return None
    return _reason(k) if k else None


def resolutions(ip: str) -> int:
    """En cuántas resoluciones ha salido esta IP para algún destino de Arx (la que más)."""
    st = _load_state()
    best = 0
    for host, ips in (st.get("seen") or {}).items():
        n = (ips or {}).get(ip)
        if isinstance(n, int) and n > best:
            best = n
    return best


def raw() -> set[str]:
    """Solo las direcciones (sin motivo), canónicas."""
    return set(static()) | set(destinations())


def arx_destination(ip) -> bool:
    """¿Es (solo) un destino que el propio Arx necesita (Telegram, IA, testigos, red, espejos…), y no algo del host que
    usa todo el sistema (sus IP, pasarelas, resolvers)? Lo segundo nunca se corta; lo primero, con la marca de los
    sockets de Arx (L2-6), se puede cortar para la cuenta de un actor sin que Arx pierda su canal."""
    c = canon(ip)
    return bool(c) and c not in static() and c in destinations(kick=False)


# ── la marca de los sockets del propio Arx (0.1.2 · lim-red, L2-6 y L2-7) ──────
# Antes, lo intocable de un destino de Arx dependía de haberlo resuelto: una CDN rota sus IP entre dos resoluciones
# horarias, y con el DNS colgado la primera decisión solo protegía las IP propias. Si un C2 o el origen de una intrusión
# compartían una IP anycast con Telegram, la IA o la red de Arx, o el corte no se hacía o Arx se quedaba sin ese canal
# hasta que decidiera una persona. De raíz: los sockets del guardián llevan una marca (SO_MARK) y las cadenas de Arx
# aceptan lo marcado antes de cualquier bloqueo (`socket mark` en los dos sentidos: la marca del socket, no la del
# paquete). Así ningún corte de Arx toca sus propios canales, sepa o no que esa IP es suya.
#   · La marca SOLA no basta (revisión de lim-red, #1): desde Linux 5.17 SO_MARK lo pone también quien tiene
#     CAP_NET_RAW (un contenedor de Docker la tiene por defecto; con la red del host, sus sockets salían «como Arx»).
#     La exención exige además que el socket sea del cgroup del servicio de Arx (`socket cgroupv2 level 2`, que solo
#     root puede cambiar): marca Y cgroup. El id del cgroup se fija al cargar la regla, así que se repone en cada arranque
#     del servicio (por su handle). Sin cgroup v2 unificado o sin `socket cgroupv2` (antes de 5.13), no hay exención:
#     falla cerrado. Un socket con la marca que no abrió el guardián se avisa en alto (flowwatch, con la marca que da el
#     núcleo), y dentro del cgroup del servicio lo descarta ownmark: la marca vale en los sockets que el guardián apuntó.
#   · Se compara el valor ENTERO: sin bits de kube-proxy y flannel (0xC000: masquerade y drop), Cilium (0x0F00), Calico
#     (0xFFFF0000) ni Tailscale (0xFF0000), y distinto de wg-quick (0xCA6C) e Istio (0x539): ni lo interpretan como suyo
#     ni sus marcas casan con la de Arx. Sin reglas `ip rule fwmark` para este valor, no cambia el enrutado.
#   · Se pone en `connect`/`connect_ex` de los sockets AF_INET/AF_INET6 del proceso del servicio (urllib, http.client y
#     ssl acaban ahí). Los hijos de Arx (nft, systemctl) no abren red; la resolución de nombres de libc no se marca (va a
#     los resolvers, que son intocables por fichero local, sin DNS).
SO_MARK = getattr(socket, "SO_MARK", 36)
OWN_MARK = 0x000030A5
_mark_lock = threading.Lock()
_opened_lock = threading.Lock()
_opened: OrderedDict = OrderedDict()      # las cookies de los sockets que marcó este proceso (también los ya cerrados)
OPENED_MAX = 8192                         # las que caben en el mapa del núcleo (ownmark.GRANTS_MAX)


def _set_mark(sock) -> None:
    from arx.modules import ownmark
    if not ownmark.grant(sock):
        return   # no se pudo apuntar como de Arx: sale sin marca, como cualquier otro
    try:
        cookie = int.from_bytes(ownmark.cookie_of(sock), sys.byteorder)
        with _opened_lock:
            _opened[cookie] = True
            _opened.move_to_end(cookie)
            while len(_opened) > OPENED_MAX:
                _opened.popitem(last=False)
        sock.setsockopt(socket.SOL_SOCKET, SO_MARK, OWN_MARK)
    except (OSError, ValueError):
        pass   # sin CAP_NET_ADMIN o fuera de Linux: el socket sale sin marca (lo de antes)


def opened(cookie) -> bool:
    """¿Es de un socket que marcó este proceso (vivo o ya cerrado)? Por su cookie, que el núcleo no repite: el número de
    inodo de uno cerrado se lo lleva el siguiente socket de cualquiera. Uno en uso se consulta en cada barrido y no
    caduca."""
    if not isinstance(cookie, int):
        return False
    with _opened_lock:
        if cookie not in _opened:
            return False
        _opened.move_to_end(cookie)
        return True


def mark_own_sockets(force: bool = False) -> bool:
    """Marca desde ya cada socket de red que abra este proceso. Solo el servicio (root en Linux), salvo `force`
    (pruebas). Idempotente y segura entre hilos."""
    if not force and not _may_resolve():
        return False
    with _mark_lock:
        cls = socket.socket
        if getattr(cls.connect, "_arx_marked", False):
            return True
        inet = (socket.AF_INET, getattr(socket, "AF_INET6", socket.AF_INET))
        orig_connect, orig_connect_ex = cls.connect, cls.connect_ex

        def connect(self, address):
            if self.family in inet:
                _set_mark(self)
            return orig_connect(self, address)

        def connect_ex(self, address):
            if self.family in inet:
                _set_mark(self)
            return orig_connect_ex(self, address)

        for fn, orig in ((connect, orig_connect), (connect_ex, orig_connect_ex)):
            fn._arx_marked = True
            fn.__wrapped__ = orig
        cls.connect, cls.connect_ex = connect, connect_ex
    return True


def unmark_own_sockets() -> None:
    """Deshace `mark_own_sockets` (pruebas)."""
    with _mark_lock:
        cls = socket.socket
        for name in ("connect", "connect_ex"):
            fn = getattr(cls, name)
            if getattr(fn, "_arx_marked", False):
                setattr(cls, name, fn.__wrapped__)


def own_cgroup(path: str = "/proc/self/cgroup") -> str | None:
    """El cgroup de nivel 2 del servicio de Arx («system.slice/arx.service»), o None si no corre en una unidad propia con
    cgroup v2 unificado (a mano, en una sesión, o un sistema híbrido): entonces no hay exención."""
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            lines = textlines(f.read(4096))
    except OSError:
        return None
    if len(lines) != 1 or not lines[0].startswith("0::/"):
        return None
    parts = [p for p in lines[0][4:].split("/") if p]
    if len(parts) < 2 or not parts[1].endswith(".service") or not parts[0].endswith(".slice"):
        return None
    if not re.match(r"^[A-Za-z0-9_.@:\-]{1,200}$", parts[0] + parts[1]):
        return None
    return f"{parts[0]}/{parts[1]}"


def _mark_handles(listing: str) -> list[tuple[str, str, int]]:
    """(cadena, handle, posición en su cadena) de las reglas de la marca de Arx en un listado con handles."""
    out, chain, pos = [], None, 0
    mark = f"0x{OWN_MARK:08x}"
    for raw in textlines(listing):
        m = re.match(r"\s*chain (\w+) \{", raw)
        if m:
            chain, pos = m.group(1), 0
            continue
        h = re.search(r"# handle (\d+)\s*$", raw)
        if h and chain:
            if f"socket mark {mark} " in raw and " accept" in raw:
                out.append((chain, h.group(1), pos))
            pos += 1
    return out


def exempted(ruleset: str, cgroup: str) -> bool:
    """¿Tiene el listado la exención de hoy (la de ese cgroup, con la marca puesta también en el paquete)?"""
    mark = f"0x{OWN_MARK:08x}"
    return f'cgroupv2 level 2 "{cgroup}" socket mark {mark} meta mark set {mark} accept' in ruleset


def mark_rules(ruleset: str, cgroup: str | None = None, handled: str | None = None,
               fresh: bool = False) -> list[list[str]]:
    """Las órdenes que dejan en CABEZA de input y output la exención de lo de Arx (marca del socket Y cgroup de su
    servicio). La regla la pone también en el paquete: ownmark, que va después en los dos sentidos, juzga lo eximido.
    `handled`: el listado con handles (`nft -a`); con él, lo de antes que no esté en cabeza, o todo si `fresh` (un
    arranque del servicio: el id del cgroup cambió), se quita y se pone de nuevo. Sin cgroup propio, se quita."""
    mark = f"0x{OWN_MARK:08x}"
    cmds: list[list[str]] = []
    present = _mark_handles(handled) if handled else []
    prefix = ["socket", "mark", mark, "meta", "mark", "set", mark]
    for chain in ("output", "input"):
        mine = [(h, pos) for c, h, pos in present if c == chain]
        ok = cgroup and exempted(ruleset, cgroup) and \
            (not handled or not fresh and len(mine) == 1 and mine[0][1] == 0)
        if ok:
            continue
        cmds += [["nft", "delete", "rule", "inet", "arx", chain, "handle", h] for h, _p in mine]
        if cgroup:
            cmds.append(["nft", "insert", "rule", "inet", "arx", chain, "socket", "cgroupv2", "level", "2",
                         f'"{cgroup}"', *prefix, "accept"])
    return cmds
