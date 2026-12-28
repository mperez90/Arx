"""Arx · witness: que alguien de fuera note si Arx deja de vigilar (W8, 0.1.0)

Un atacante con root que quiere trabajar a gusto primero ciega al guardián: lo para, lo congela (SIGSTOP), le corta la
salida o borra lo que anotó. Desde dentro del host nada de eso se puede impedir del todo; lo que sí se puede es que
alguien de FUERA lo note en minutos y que lo visto antes ya esté fuera. Eso hace este módulo, en el lado del servidor
protegido:

  · un latido firmado (Ed25519, llave propia `witness.key`) cada minuto a cada testigo: número de latido (sin
    repeticiones), boot_id, pid y arranque, último barrido del guardián (un guardián colgado o congelado se nota aunque
    el proceso siga vivo), sensores, modo, la cabeza del registro encadenado (logchain) y, si la hay, la pausa que
    declaraste con tu palabra;
  · con el latido viajan las líneas nuevas del registro de incidentes (por cursor): lo grave sale en segundos, no al
    minuto (logchain.written lo despierta);
  · al parar (ExecStopPost) un último latido dice por qué: reinicio, apagado, desinstalación, tu pausa o una parada que
    nadie anunció;
  · opcional, una URL «dead-man» (healthchecks.io, Uptime Kuma…) a la que se llama en cada latido sano.

El testigo (`arx witness serve`, witness_server.py) corre en OTRO host: verifica firma, orden y cadena, guarda su copia
del registro y avisa por sus canales si el latido falta, si la cadena se rompe o si algo cambia sin aviso.

Transporte: HTTPS con el certificado del testigo FIJADO (su sha256 se da al emparejar), sin depender de una CA. La llave
de la cadena (logchain.anchor) solo viaja al emparejar, por ese canal fijado.

Lo que ya llegó al testigo no se borra de él, y tomar el control deja una señal: un latido que falta, un guardián
parado, una cadena que no sigue.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone

from arx import __version__, config, consensus, ed25519
from arx.i18n import tr
from arx.modules import logchain, logcursor
from arx.modules import treeops

DEFAULT_INTERVAL_S = 60
MIN_INTERVAL_S, MAX_INTERVAL_S = 15, 600
TIMEOUT_S = 10
FINAL_TIMEOUT_S = 5           # el último latido (ExecStopPost) no retrasa la parada
MAX_BATCH_LINES = logcursor.MAX_BATCH_LINES
MAX_BATCH_BYTES = logcursor.MAX_BATCH_BYTES
MAX_BATCHES = 8               # por testigo y latido; lo que quede, en el siguiente (que llega en segundos)
# R-N2 (0.1.2): lo que el latido sellado puede medir como mucho. El testigo corta en MAX_BODY = 2 MiB (413); con
# margen para las cabeceras y lo que el testigo añada. Un lote que no cabe se parte; una línea sola que no cabe se
# salta (hueco anotado en los dos lados), para que una línea enorme no atasque el testigo para siempre.
SEND_MAX_BODY = 1536 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_PAUSE_S = 24 * 3600
STALL_S = 300                 # sin barrido en este tiempo, el latido dice «guardián parado»
WATCHDOG_STALE_S = 600        # sin barrido en este tiempo, deja de avisar a systemd (WatchdogSec lo reinicia)
WAKE_GAP_S = 2.0              # entre dos latidos despertados por algo grave: agrupa una ráfaga


# ── la llave del latido ──────────────────────────────────────────────────────
def _key_path():
    return config.state_dir() / "witness.key"


def secret() -> bytes:
    """La llave del latido: se crea una vez (0600) y nunca sale del host (al testigo solo va la pública). Si la tiene el gate,
    solo la lee él."""
    from arx.modules import gatesign
    gatesign.only_here()
    return config.secret_once(_key_path())


def public_hex(sec: bytes | None = None) -> str:
    """La pública del latido. 0.1.2 (gatesign): con la llave en el gate, la que él dice (aquí no se lee)."""
    if sec is None:
        from arx.modules import gatesign
        if gatesign.held():
            return gatesign.pubs()[gatesign.WITNESS]
    return ed25519.public_key(sec or secret()).hex()


def _signing_key() -> bytes | None:
    """La llave del latido para firmar aquí, o None si la tiene el gate (firma él: gatesign)."""
    from arx.modules import gatesign
    return None if gatesign.held() else secret()


def agent_id(pub_hex: str) -> str:
    """El nombre de este servidor ante el testigo: lo deriva cada uno de la llave pública (nadie elige el de otro)."""
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:32]


# ── ajustes y estado ─────────────────────────────────────────────────────────
def settings(cfg: dict | None = None) -> dict:
    w = ((cfg if cfg is not None else config.load_config()) or {}).get("witness") or {}
    try:
        interval = int(w.get("interval_s") or DEFAULT_INTERVAL_S)
    except (TypeError, ValueError):
        interval = DEFAULT_INTERVAL_S
    targets = [t for t in w.get("targets") or [] if isinstance(t, dict) and t.get("url") and t.get("pin")]
    return {"targets": targets, "interval_s": max(MIN_INTERVAL_S, min(MAX_INTERVAL_S, interval)),
            "deadman_url": w.get("deadman_url") or "", "deadman_fail_url": w.get("deadman_fail_url") or ""}


def enabled(cfg: dict | None = None) -> bool:
    s = settings(cfg)
    return bool(s["targets"] or s["deadman_url"])


def _state_path():
    return config.state_dir() / "witness_state.json"


def _load() -> dict:
    st = config.read_json(_state_path(), {})
    return st if isinstance(st, dict) else {}


_SOURCE = ["service"]   # quién firma en este proceso: el servicio, o la CLI (arx witness test|pause) y la parada


def set_source(name: str) -> None:
    _SOURCE[0] = name


def _next_hseq(source: str | None = None) -> int:
    """Cada mensaje firmado lleva un número mayor que el anterior de su misma fuente (el testigo rechaza repeticiones).
    El servicio y la CLI llevan cuentas separadas: un latido de la CLI firmado a la vez que uno del servicio no hace
    que el otro llegue «viejo»."""
    key = "hseq" if (source or _SOURCE[0]) == "service" else "hseq_cli"
    with config.locked("witness"):
        st = _load()
        n = int(st.get(key) or 0) + 1
        st[key] = n
        config.write_json(_state_path(), st)
    return n


def _update_target(url: str, **values) -> dict:
    """Lo que se sabe de ese testigo. Un valor que es una función recibe el que hay guardado y da el nuevo."""
    with config.locked("witness"):
        st = _load()
        t = dict((st.get("targets") or {}).get(url) or {})
        t.update({k: v(t.get(k)) if callable(v) else v for k, v in values.items()})
        st.setdefault("targets", {})[url] = t
        config.write_json(_state_path(), st, soft=True)
    return t


def _target_state(url: str) -> dict:
    return dict((_load().get("targets") or {}).get(url) or {})


def kd2_ready(cfg: dict | None = None) -> bool:
    """Tercera revisión de L3 (T3): ¿todos los testigos de este servidor entienden la derivación v2 de la llave del
    registro? (lo anuncian en cada respuesta: `caps` con «kd2»; uno ≤ 0.1.1.1 no). Sin testigos, sí."""
    targets = settings(cfg)["targets"]
    if not targets:
        return True
    st = _load().get("targets") or {}
    return all((st.get(t["url"]) or {}).get("kd2") is True for t in targets)


def rekey_ready(cfg: dict | None = None) -> bool:
    """0.1.2 (gatesign): ¿todos los testigos de este servidor saben seguir una llave del registro sustituida (caps
    «rekey»)? Sin testigos, sí."""
    targets = settings(cfg)["targets"]
    if not targets:
        return True
    st = _load().get("targets") or {}
    return all((st.get(t["url"]) or {}).get("rekey") is True for t in targets)


def fs_anchor(url: str, head: dict) -> dict | None:
    """0.1.3 (fsseal): con qué comprueba ese testigo los sellos por línea, por el canal fijado, si los conoce («fs1») y
    aún no dijo que tiene los de este árbol. None si no toca."""
    tst = _target_state(url)
    if not head.get("fs_tree") or tst.get("fs1") is not True or tst.get("wfs") == head["fs_tree"]:
        return None
    anc = logchain.anchor()
    fs = anc.get("fs")
    return {**fs, "id": anc["id"]} if fs and anc.get("id") == head.get("id") else None


def _plain_anchor(anc: dict) -> dict:
    """El ancla sin las llaves por línea: van aparte (fs_anchor), cuando el testigo dice que las conoce."""
    return {k: v for k, v in anc.items() if k != "fs"}


def _caps(resp: dict) -> set:
    c = resp.get("caps") if isinstance(resp, dict) else None
    return {x for x in c if isinstance(x, str)} if isinstance(c, list) else set()


# ── lo que el guardián cuenta al latido ──────────────────────────────────────
_guard = {"started": time.time(), "last_sweep": None, "sweeps": 0, "interval": None, "enforce": None,
          # C2-3: lo mismo en CLOCK_BOOTTIME, que no mueve la pared: lo que decide si el guardián sigue vivo
          "started_b": time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)), "last_sweep_b": None}


def note_sweep(enforce: bool, interval: float) -> None:
    """El guardián, al terminar cada barrido."""
    from arx import obstime
    _guard.update(last_sweep=time.time(), last_sweep_b=obstime.boot_now(), sweeps=_guard["sweeps"] + 1,
                  interval=interval, enforce=enforce)


def guard_fresh(now: float | None = None, stale: float = WATCHDOG_STALE_S) -> bool:
    """¿Barrió el guardián hace menos de `stale`? Por CLOCK_BOOTTIME (C2-3): atrasar la pared no lo hace «fresco» ni
    adelantarla lo da por colgado. `now` (de pared) solo para un registro sin reloj de arranque."""
    from arx import obstime
    last_b = _guard.get("last_sweep_b")
    if last_b is None and _guard["last_sweep"] is not None:   # un barrido sin su reloj de arranque: la pared, acotada
        now = time.time() if now is None else now
        return 0 <= now - _guard["last_sweep"] < stale
    return 0 <= obstime.boot_now() - (last_b if last_b is not None else _guard["started_b"]) < stale


def _boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", newline="\n") as f:
            return f.read().strip()
    except OSError:
        return None


def _uptime() -> float | None:
    try:
        with open("/proc/uptime", newline="\n") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


_started_cache: list = [None]


def _started() -> float:
    """Cuándo arrancó este proceso (de /proc, no del reloj de Python): pid + arranque identifican la instancia. Se
    calcula una vez: reloj menos uptime varía unas centésimas entre dos lecturas, y el testigo compara igualdades."""
    if _started_cache[0] is None:
        _started_cache[0] = _started_now()
    return _started_cache[0]


def _started_now() -> float:
    try:
        with open(f"/proc/{os.getpid()}/stat", newline="\n") as f:
            ticks = int(f.read().rsplit(")", 1)[1].split()[19])
        up = _uptime()
        if up is not None:
            return round(time.time() - up + ticks / os.sysconf("SC_CLK_TCK"), 1)
    except (OSError, ValueError, IndexError):
        pass
    return round(_guard["started"], 1)


# ── la pausa que declaras ────────────────────────────────────────────────────
def _pause_path():
    return config.state_dir() / "witness_pause.json"


def pause_info(now: float | None = None) -> dict | None:
    now = time.time() if now is None else now
    p = config.read_json(_pause_path(), {})
    if not isinstance(p, dict):
        return None
    try:
        until = float(p.get("until") or 0)
    except (TypeError, ValueError):
        return None
    from arx import obstime
    # C2-2: con su plazo (obstime), la pared no la alarga ni la acorta; una de antes, con la pared y acotada
    if not obstime.alive({**p, "at": p.get("since")}, ttl_max=MAX_PAUSE_S, now=now):
        return None
    return {"until": min(until, float(p.get("since") or now) + MAX_PAUSE_S), "since": p.get("since"),
            "reason": str(p.get("reason") or "")[:200]}


def set_pause(seconds: float, reason: str, now: float | None = None) -> dict:
    """Vas a parar Arx (mantenimiento): el testigo lo sabe y no te avisa de su silencio hasta `until`. Nunca más de 24 h,
    y el propio testigo te avisa al recibirla: una pausa que no pusiste tú no pasa callada."""
    now = time.time() if now is None else now
    seconds = max(60.0, min(float(seconds), MAX_PAUSE_S))
    from arx import obstime
    p = {"since": now, "until": now + seconds, "reason": str(reason or "")[:200], "plazo": obstime.stamp(seconds)}
    config.write_json(_pause_path(), p)
    return p


def end_pause() -> None:
    try:
        treeops.remove(_pause_path(), missing_ok=False)
    except FileNotFoundError:
        pass


# ── el latido ────────────────────────────────────────────────────────────────
def build(state: str = "running", why: str | None = None, entries: list[str] | None = None,
          extra: dict | None = None, now: float | None = None) -> dict:
    from arx.modules import guard, sensors
    now = time.time() if now is None else now
    last = _guard["last_sweep"]
    watch = guard.watch_status() or {}
    beat = {
        "v": 1, "type": "beat", "host": socket.gethostname()[:128], "at": datetime.fromtimestamp(now, timezone.utc)
        .isoformat(timespec="seconds"), "t": round(now, 3), "state": state, "why": why,
        "boot_id": _boot_id(), "uptime_s": _uptime(), "pid": os.getpid(), "started": _started(),
        "version": __version__, "enforce": _guard["enforce"] if _guard["enforce"] is not None else guard.mode_seen(),
        "guard": {"last_sweep": last, "sweeps": _guard["sweeps"], "interval": _guard["interval"],
                  "stalled": state == "running" and not guard_fresh(now, STALL_S)},
        "sensors": {**{k: bool(v) for k, v in sensors.available().items()}, "arx-gate": _gate_on()},
        "watch": {"process": (watch.get("process") or {}).get("mode"),
                  "sensitive_files": (watch.get("sensitive_files") or {}).get("mode"),
                  "config_events": (watch.get("config_events") or {}).get("healthy")},
        "chain": logchain.head(), "pause": pause_info(now), "interval": settings()["interval_s"],
        "entries": entries or [], "source": _SOURCE[0],
    }
    try:   # 0.1.2 (S3): el gate que el guardián sigue: un reinicio con otras cuentas lo ve también el testigo
        from arx.modules import selfprotect
        if _SOURCE[0] == "service" and (g := selfprotect.gate_beat()).get("started"):
            beat["gate"] = g
    except Exception:  # noqa: BLE001 - el latido sale igual
        pass
    if _SOURCE[0] == "service":
        from arx.modules import outscan
        try:
            if (decl := outscan.declared()) is not None:
                beat["ports"] = decl   # rc10 (4b): el testigo llama desde fuera y compara
        except Exception:  # noqa: BLE001 — declarar puertos nunca tumba el latido
            pass
    try:   # revisión de L1 (punto 5a): «escudo N/N verificado» y lo que falta
        from arx.modules import kcover
        if (shield := kcover.shield_summary()) is not None:
            beat["shield"] = shield
    except Exception:  # noqa: BLE001 - el latido nunca se cae por esto
        pass
    try:   # 0.1.3 (B69): la cabeza del registro público de la red que ve este host; el testigo compara las de todos
        from arx import relaylog
        if (head := relaylog.tip()) is not None:
            beat["netlog"] = head
    except Exception:  # noqa: BLE001 - el latido sale igual
        pass
    beat.update(extra or {})
    return beat


def peer_ips() -> set[str]:
    """Las IP de los testigos a los que este servidor late: su escaneo desde fuera no es un escaneo hostil."""
    out: set[str] = set()
    for t in (_load().get("targets") or {}).values():
        ip = t.get("peer") if isinstance(t, dict) else None
        if isinstance(ip, str) and ip:
            out.add(ip[7:] if ip.startswith("::ffff:") else ip)
    return out


def _gate_on() -> bool:
    from arx.modules import filewatch
    try:
        return filewatch.gate_active()
    except Exception:
        return False


def _sealed(beat: dict, sec: bytes | None) -> dict:
    """El latido firmado: aquí con `sec`, o por el gate si la llave es suya (sec None). gatesign.Unavailable si el gate
    no lo firma: entonces no sale nada (el testigo nota el silencio)."""
    pub = public_hex(sec)
    source = beat.get("source") or _SOURCE[0]
    beat = {**beat, "agent": agent_id(pub), "source": source, "hseq": _next_hseq(source)}
    if sec is None:
        from arx.modules import gatesign, life
        life.handover()
        return {"agent": beat["agent"], "sealed": gatesign.seal_beat(beat)}
    if isinstance(beat.get("life_ask"), dict):
        from arx.modules import life
        beat = life.dress({**beat, "ask": beat["life_ask"]}, beat["life_ask"].get("leaving"))
    return {"agent": beat["agent"], "sealed": consensus.seal(beat, sec)}


# ── transporte: HTTPS con el certificado fijado ──────────────────────────────
class PinError(Exception):
    pass


def cert_pin(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _norm_pin(pin: str) -> str:
    return str(pin or "").replace(":", "").strip().lower()


def post(url: str, pin: str, path: str, obj: dict, timeout: float = TIMEOUT_S) -> dict:
    """POST JSON a un testigo. Antes de enviar un byte se comprueba que el certificado es el fijado (sha256 del DER):
    sin CA, sin nombres; un intermediario no pasa."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("witness url must be https://host:port")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # la confianza es el pin, comprobado abajo antes de enviar nada
    conn = http.client.HTTPSConnection(u.hostname, u.port or 8445, context=ctx, timeout=timeout)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True) or b""
        try:
            peer = str(conn.sock.getpeername()[0])
        except (OSError, IndexError):
            peer = None
        if not hmac.compare_digest(cert_pin(der), _norm_pin(pin)):
            raise PinError(tr("the witness certificate is not the pinned one (someone in between, or the witness "
                              "changed its certificate)"))
        body = json.dumps(obj, ensure_ascii=True).encode()
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json",
                                                       "User-Agent": f"arx/{__version__}"})
        r = conn.getresponse()
        data = r.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("witness response too large")
        try:
            out = json.loads(data or b"{}")
        except ValueError:
            out = {}
        if not isinstance(out, dict):
            out = {}
        out.setdefault("ok", r.status == 200)
        out["_status"] = r.status
        out["_peer"] = peer
        return out
    finally:
        conn.close()


# ── el registro por cursor ───────────────────────────────────────────────────
def _log_path():
    from arx.modules import response
    return response._incidents_path()


def _seq_of(raw: bytes) -> tuple[str | None, int | None]:
    return logcursor.seq_of(raw)


def find_offset(path, chain_id: str | None, after_seq: int | None) -> int:
    return logcursor.locate(path, chain_id, after_seq)[0]


def locate(path, chain_id: str | None, after_seq: int | None) -> tuple[int, bool]:
    return logcursor.locate(path, chain_id, after_seq)


def read_batch(path, offset: int) -> tuple[list[str], int, int | None, int]:
    return logcursor.read_batch(path, offset, MAX_BATCH_LINES, MAX_BATCH_BYTES)


def _line_before(path, off: int) -> bytes | None:
    return logcursor.line_before(path, off)


def _tail_hash(raw: bytes | None) -> str | None:
    return logcursor.tail_hash(raw)


def _cursor(url: str, path) -> dict:
    """El cursor de un testigo, revisado contra el fichero (logcursor.revalidate)."""
    return logcursor.revalidate(_target_state(url), path)


def _life_ask(tst: dict, state: str) -> dict | None:
    """0.1.3 (A04): lo que se le pide a la llave de vida para este testigo, que dio su nombre y su reto en el latido
    anterior. Solo desde el guardián: la CLI es otro proceso y no se da por vivo en su nombre."""
    from arx.modules import life
    got = tst.get("life")
    if not isinstance(got, dict) or not life.in_guard() or not re.fullmatch(r"[0-9a-f]{32}", str(got.get("to") or "")):
        return None
    left = life.LEAVING[0] if state == "stopped" else None
    return {"to": got["to"], "nonce": str(got.get("nonce") or ""), "ack": got.get("last") or 0,
            "since": got["n"] if type(got.get("n")) is int else -1, **({"leaving": left} if left else {})}


def _life_heard(resp: dict, target: dict, asked: bool = False) -> dict | None:
    """El reto que da el testigo, y lo que vio de este servidor mientras no estaba: al registro."""
    from arx.modules import life
    got = resp.get("life")
    if not isinstance(got, dict) or not life.in_guard():
        return None
    saw = [e for e in got["saw"] if isinstance(e, dict)][:32] if isinstance(got.get("saw"), list) else []
    if asked and resp.get("ok") and life.LEAVING[0] is None:
        from arx.modules import bootclock
        bootclock.outside("witness", saw)
    if saw and life.LEAVING[0] is None:
        try:
            life.tell(saw, tr("your witness {name}", name=str(target.get("name") or target["url"])[:60]))
        except Exception as err:  # noqa: BLE001 - se vuelve a decir en el latido siguiente
            from arx.modules import vitals
            vitals.swallowed("witness._life_heard", err)
            return None
    return {k: got.get(k) for k in ("to", "nonce", "n", "last")}


def _send(target: dict, sec: bytes, state: str, why: str | None, timeout: float) -> dict:
    """Un latido (con sus lotes) a un testigo. Devuelve lo que pasó, también para `arx witness status`."""
    url, pin = target["url"], target["pin"]
    path = _log_path()
    sent_lines = 0
    want_retries = 0
    console = None
    # W10: el resumen y los resultados de sus acciones, en el primer lote y SOLO en el latido del servicio: la
    # consola no los toma de un latido de la CLI (arx witness test|pause) y se perderían
    if target.get("console") and _SOURCE[0] == "service":
        from arx.console import relay
        try:
            console = {"console": relay.summary(url), "console_results": relay.take_results(url)}
        except Exception:  # noqa: BLE001 - la consola nunca tumba el latido del testigo
            console = None
    max_bytes, fits, batches, again = MAX_BATCH_BYTES, 0, 0, False
    while batches < MAX_BATCHES:
        with config.locked("logchain"):   # lote y cabeza a la vez: una línea escrita entre medias no parece un salto
            cur = _cursor(url, path)
            # 04-M9: lo pendiente puede estar aún en el fichero apartado por la rotación
            lines, new_off, last_seq, waiting = logcursor.read_batch(cur.get("path") or path, cur["offset"],
                                                                     MAX_BATCH_LINES, max_bytes)
            head = logchain.head()
        extra = {"unsealed_waiting": waiting} if waiting else {}
        if cur.get("gap"):   # R9: lo que tocaba ya lo borró la retención: el testigo lo anota como hueco, no como recorte
            extra["gap_ok"] = True
        if _target_state(url).get("gap_ok"):
            extra["gap_ok"] = True   # lo que el testigo pidió ya no está aquí (recortado antes de salir): que lo anote
        if head.get("id") and head.get("id") != cur.get("id") and cur.get("id"):
            extra["anchor"] = _plain_anchor(logchain.anchor())   # la cadena empezó de nuevo aquí: el testigo lo avisa y sigue
        elif (ra := rekey_anchor(url, head)) is not None:
            extra["anchor"] = ra
        elif extra.get("gap_ok") and lines:
            rs = _resync(path, lines, _target_state(url).get("wkep"))
            if rs:
                extra["resync"] = rs   # N1: con qué cabeza y pasos sigue la llave tras el hueco
        if (fs := fs_anchor(url, head)) is not None:
            extra["fs"] = fs
        tst = _target_state(url)
        if batches == 0 and _SOURCE[0] == "service" and int(tst.get("skel_next") or 0) < int(tst.get("skel_total") or 0):
            nxt = int(tst.get("skel_next") or 0)   # revisión C1: la siguiente página del esqueleto de certificados
            extra["skel"] = {"from": nxt, "certs": logchain.cert_skeleton()[nxt:nxt + SKELETON_PAGE]}
        if batches == 0 and (ask := _life_ask(tst, state)):
            extra["life_ask"] = ask
        audit = _audit_block(url, tst, lines)
        if audit is not None:
            extra["audit"] = audit
        beat = build(state, why, lines, {**extra, "chain": head, **(console or {})})
        if lines and _body_size(beat) > SEND_MAX_BODY and fits < 2 * MAX_BATCHES:
            # R-N2: no cabe. Se vuelve a leer solo lo que cabe (unidades enteras: una línea sellada con lo sin sellar
            # que ata); si ni la primera cabe, se salta con su hueco anotado aquí y en el testigo. Sin gastar lotes
            fits += 1
            if _units(lines) > 1:
                fit = _fit_bytes(beat, lines)
                max_bytes = fit if 0 < fit < new_off - cur["offset"] else 1   # 1: solo la primera unidad
            else:
                _skip_unsendable(url, cur, head, lines, new_off, last_seq)
                max_bytes = MAX_BATCH_BYTES
            continue
        max_bytes = MAX_BATCH_BYTES
        batches += 1
        try:
            sealed = _sealed(beat, sec)
        except Exception as e:  # noqa: BLE001 - 0.1.2 (gatesign): sin firma del gate no sale el latido
            _console_back(url, console)
            return _update_target(url, last_error=tr("not signed by the gate ({why})",
                                                    why=str(getattr(e, "why", None) or type(e).__name__))[:200],
                                  last_try=time.time())
        try:
            resp = post(url, pin, "/v1/beat", sealed, timeout=timeout)
        except PinError as e:
            _console_back(url, console)
            return _update_target(url, last_error=str(e), last_try=time.time())
        except (OSError, ValueError, http.client.HTTPException) as e:
            _console_back(url, console)
            return _update_target(url, last_error=f"{type(e).__name__}: {e}"[:200], last_try=time.time())
        now = time.time()
        if console is not None and resp.get("ok"):
            console = None   # entregado
        if target.get("console"):
            heard_soon(resp)   # solo una consola tiene pantalla: otro testigo no acelera el latido
        if target.get("console") and resp.get("actions"):
            # en cualquier lote que las traiga (la consola vacía su cola al entregarlas); TLS fijado: es esa consola
            from arx.console import relay
            try:
                relay.handle(url, resp.get("actions"))
            except Exception:  # noqa: BLE001
                pass
        if (known := _life_heard(resp, target, asked="life_ask" in extra)) is not None:
            _update_target(url, life=known)
            if resp.get("error") == "old beat" and not again:
                again, batches = True, 0      # su cuenta va por delante (una instantánea restaurada): con el reto nuevo
                continue
        if resp.get("ok"):
            ack = resp.get("ack") or {}
            values = {"last_ok": now, "last_try": now, "last_error": None, "notes": resp.get("notes") or []}
            if isinstance(ack.get("key_ep"), int):
                values["wkep"] = ack["key_ep"]   # la época de la llave del testigo (para un resync tras un hueco)
            if isinstance(resp.get("skel_next"), int):
                values["skel_next"] = resp["skel_next"]
            values["kd2"] = "kd2" in _caps(resp)   # T3: lo que sabe derivar este testigo
            values["rekey"] = "rekey" in _caps(resp)   # gatesign: y si sigue una llave sustituida
            values["fs1"] = "fs1" in _caps(resp)   # 0.1.3: y si comprueba los sellos por línea
            if isinstance(ack.get("fs"), str):
                values["wfs"] = ack["fs"][:16]
            elif values["fs1"] and ack.get("id"):
                values["wfs"] = None     # las conoce y no tiene ninguna (perdió su estado): otra vez
            if isinstance(ack.get("rekey_ep"), int):
                values["wrekey"] = ack["rekey_ep"]
            if resp.get("_peer"):
                values["peer"] = resp["_peer"]   # su escaneo desde fuera (rc10) no es un escaneo hostil
            if _SOURCE[0] == "service":   # 0.1.3: qué ve desde fuera cuando hay un NAT en medio; a un latido de la CLI no se lo dice
                from arx.modules import natmap
                values["nat"] = natmap.clean(resp.get("outscan"), now)
            if lines:
                values.update(offset=new_off, seq=last_seq, id=head.get("id"), ino=cur.get("ino"),
                              tail=_tail_hash(lines[-1].encode("utf-8", "surrogateescape")), gap_ok=False)
                sent_lines += len(lines)
            if ack.get("id") and not lines and cur.get("id") is None:
                values.update(id=ack.get("id"), seq=ack.get("seq"))
            more = False
            if _SOURCE[0] == "service":
                from arx.modules import coldref
                values[coldref.CAP] = coldref.CAP in _caps(resp)   # 0.1.3 (A19): y si audita el disco en frío
                if audit is not None:
                    heard, more = coldref.moved_on(audit, tst, coldref.heard(url, resp))
                    values.update(heard)
            _update_target(url, **values)
            if (not lines or new_off == cur["offset"]) and not more:
                break
            continue
        if resp.get("_status") == 413 and lines and fits < 2 * MAX_BATCHES:
            # R-N2: un testigo con un tope menor que el nuestro: la mitad; una unidad sola que no cabe, se salta
            fits += 1
            if _units(lines) > 1:
                max_bytes = max(1, (new_off - cur["offset"]) // 2)
            else:
                _skip_unsendable(url, cur, head, lines, new_off, last_seq)
            continue
        if resp.get("want_from") is not None and want_retries < 2:
            # el testigo va por otro sitio (le falta algo o ya lo tiene): el cursor se recoloca donde dice
            want_retries += 1
            ack = resp.get("ack") or {}
            # R9 (0.1.2): en todos los ficheros (lo pedido puede estar en uno apartado por la rotación), y el cursor
            # se queda con el offset Y el inodo de ese fichero: un offset del actual aplicado a un apartado mandaba un
            # trozo de línea (alerta crítica falsa en el testigo)
            where, off, exact, lost = logcursor.locate_any(path, ack.get("id") or cur.get("id"),
                                                           int(resp["want_from"]) - 1)
            try:
                wino = os.stat(where).st_ino
            except OSError:
                wino = None
            _update_target(url, offset=off, ino=wino, seq=int(resp["want_from"]) - 1,
                           id=ack.get("id") or cur.get("id"), gap_ok=not exact or bool(lost), tail=None)
            continue
        _console_back(url, console)
        return _update_target(url, last_error=str(resp.get("error") or f"HTTP {resp.get('_status')}")[:200],
                              last_try=now)
    return _update_target(url, shipped=int(_target_state(url).get("shipped") or 0) + sent_lines)


def _audit_block(url: str, tst: dict, lines: list) -> dict | None:
    """0.1.3 (A19): lo que le falta a ese testigo para auditar el disco. Solo en el latido del servicio, y en un lote que
    deja sitio."""
    if _SOURCE[0] != "service":
        return None
    from arx.modules import coldref
    try:
        return coldref.block(url, tst, room=sum(map(len, lines)) < 256 * 1024)
    except Exception as err:  # noqa: BLE001 - el latido sale igual
        from arx.modules import vitals
        vitals.swallowed("coldref.block", err)
        return None


def rekey_anchor(url: str, head: dict) -> dict | None:
    """0.1.2 (gatesign): la llave del registro se sustituyó (log_rekey): la nueva va en el latido, por el canal fijado,
    hasta que ese testigo diga que la tiene. None si no toca."""
    if type(head.get("rekey_ep")) is not int or tst_rekey(url) >= head["rekey_ep"]:
        return None
    anc = logchain.anchor()
    if anc.get("id") == head.get("id") and type(anc.get("ep")) is int and anc["ep"] >= head["rekey_ep"]:
        return {**_plain_anchor(anc), "rekey": True}
    return None


def tst_rekey(url: str) -> int:
    """La época de la última llave del registro que ese testigo dice tener (-1 si ninguna)."""
    v = _target_state(url).get("wrekey")
    return v if type(v) is int else -1


def _resync(path, lines: list[str], wkep) -> dict | None:
    """Verificación final N1: tras un hueco (una línea saltada, lo que la retención borró antes de salir, lo que el
    testigo pidió y ya no está), el testigo derivaba la llave con la cabeza de la última línea que TENÍA, no con la de
    las que faltan: otra llave, y «el sello no coincide» en cada línea siguiente para siempre. Se le manda el seq y la
    cabeza de la última línea omitida (el `prev` de la primera que recibe) y los pasos de la llave entre medias; los
    sellos siguientes confirman que eran verdad (una cabeza falsa da otra llave y no cuadra)."""
    for text in lines:
        obj = logchain.parse(text.encode("utf-8", "surrogateescape")) or {}
        chain = obj.get(logchain.FIELD)
        if isinstance(chain, dict) and isinstance(chain.get("seq"), int) and isinstance(chain.get("prev"), str):
            try:
                steps = logchain.resync_steps(path, wkep if isinstance(wkep, int) else None, chain["seq"])
            except Exception:  # noqa: BLE001 - sin pasos, el testigo sigue con la cabeza (vale dentro de una época)
                steps = []
            return {"seq": chain["seq"] - 1, "head": chain["prev"], "steps": steps}
    return None


def _body_size(beat: dict) -> int:
    """Lo que medirá el cuerpo del POST de este latido una vez sellado (base64 del canónico, firma, agente), sin
    sellarlo: sellar gasta un hseq."""
    return 4 * ((len(consensus.canonical(beat)) + 2) // 3) + 512


def _units(lines: list[str]) -> int:
    """Cuántas líneas selladas trae el lote (cada una con lo sin sellar que ata delante es una unidad)."""
    return sum(1 for t in lines if logcursor.seq_of(t.encode("utf-8", "surrogateescape"))[1] is not None)


def _fit_bytes(beat: dict, lines: list[str]) -> int:
    """Los bytes del fichero de las primeras unidades del lote (línea sellada + lo sin sellar que ata) que caben en
    un latido; 0 si ni la primera cabe. Estimación: read_batch corta en el primer final de unidad tras esos bytes."""
    room = (SEND_MAX_BODY - _body_size({**beat, "entries": []})) * 3 // 4
    used = fit = unit = 0
    for text in lines:
        raw = text.encode("utf-8", "surrogateescape")
        used += len(consensus.canonical(text)) + 1
        unit += len(raw) + 1
        if used > room:
            break
        if logcursor.seq_of(raw)[1] is not None:
            fit, unit = fit + unit, 0
    return fit


def _skip_unsendable(url: str, cur: dict, head: dict, lines: list[str], new_off: int, last_seq) -> None:
    """R-N2: una línea (con lo sin sellar que ata) que no cabe en ningún latido. El cursor la deja atrás con gap_ok
    (el testigo anota un hueco, no un recorte) y queda dicho aquí con su seq y su sha256: lo que no llegó al testigo
    sigue en el registro local y su huella, en la línea que lo cuenta."""
    raw = "\n".join(lines).encode("utf-8", "surrogateescape")
    _update_target(url, offset=new_off, seq=last_seq, id=head.get("id") or cur.get("id"), ino=cur.get("ino"),
                   tail=_tail_hash(lines[-1].encode("utf-8", "surrogateescape")), gap_ok=True)
    from arx.modules import response
    try:
        response.record({"kind": "witness_line_skipped", "sev": "high", "fp_key": f"witness_line_skipped:{last_seq}",
                         "seq": last_seq, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                         "witness": url,
                         "detail": tr("line {seq} of the incident log ({kb} KiB) does not fit in a heartbeat and was "
                                      "not sent to the witness {url}; it stays in the local log and the witness "
                                      "notes the gap", seq=last_seq, kb=len(raw) // 1024, url=url)})
    except Exception:  # noqa: BLE001 - anotarlo nunca tumba el latido
        pass


def _console_back(url: str, console: dict | None) -> None:
    """El latido no llegó: los resultados vuelven a la cola para el siguiente."""
    if console and console.get("console_results"):
        from arx.console import relay
        relay.give_back(url, console["console_results"])


def _ping(url: str, timeout: float) -> bool:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        return False
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"arx/{__version__}"}),
                                    timeout=timeout) as r:  # noqa: S310 (solo http/https, comprobado arriba)
            r.read(1024)
        return True
    except (OSError, ValueError):
        return False


def beat_once(cfg: dict | None = None, state: str = "running", why: str | None = None,
              timeout: float = TIMEOUT_S) -> dict:
    """Un latido a cada testigo y la llamada dead-man. Nunca lanza: lo que falle queda en el estado."""
    s = settings(cfg)
    out = {}
    if s["targets"]:
        sec = _signing_key()
        for t in s["targets"]:
            try:
                out[t["url"]] = _send(t, sec, state, why, timeout)
            except Exception as e:  # un testigo roto nunca tumba el latido de los demás
                out[t["url"]] = {"last_error": f"{type(e).__name__}: {e}"[:200]}
    if s["deadman_url"] and state == "running":
        healthy = guard_fresh(time.time(), STALL_S)
        url = s["deadman_url"] if healthy else (s["deadman_fail_url"] or "")
        if url:
            ok = _ping(url, timeout)
            with config.locked("witness"):
                st = _load()
                st["deadman"] = {"at": time.time(), "ok": ok, "healthy": healthy}
                config.write_json(_state_path(), st, soft=True)
            out["deadman"] = {"ok": ok}
    return out


# ── el hilo del latido (en el servicio) ──────────────────────────────────────
_fleet_queue: deque = deque(maxlen=500)


def fleet_findings(findings: list[dict]) -> None:
    """El guardián deja aquí lo nuevo para la consola de flota; la red va en el hilo del latido, nunca en el barrido."""
    _fleet_queue.extend(findings)


_NOTIFY_KEYS = ("NOTIFY_SOCKET", "WATCHDOG_PID", "WATCHDOG_USEC")
_notify_env: dict[str, str] = {}


def keep_notify_private() -> None:
    """El socket de notificación de systemd es del proceso principal del servicio: se guarda aquí y se quita del
    entorno, para que ningún hijo lo herede y le hable a systemd en nombre de arx.service (el diario se llenaba de
    «Got notification message from PID …, but reception only permitted for main PID»)."""
    for k in _NOTIFY_KEYS:
        v = os.environ.pop(k, None)
        if v is not None:
            _notify_env[k] = v


def _notify_var(k: str) -> str | None:
    return _notify_env.get(k) or os.environ.get(k)


def _sd_notify(msg: str) -> bool:
    addr = _notify_var("NOTIFY_SOCKET")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            s.sendall(msg.encode())
        return True
    except OSError:
        return False


class Heartbeater(threading.Thread):
    """Cada `interval` (o en segundos si se escribió algo grave): la llave del registro avanza, el latido sale a cada
    testigo, la consola de flota recibe lo suyo y systemd sabe que el guardián sigue barriendo (WatchdogSec)."""

    def __init__(self, cfg: dict):
        super().__init__(name="arx-heartbeat", daemon=True)
        self.cfg = cfg
        self.stop = threading.Event()
        self.beats = 0
        # atado a los directorios con que nació: en un servicio no cambian nunca; si cambian (las pruebas cambian de
        # estado entre una y otra), este hilo ya no es de nadie y se para en vez de latir con lo de otro
        self.dirs = (str(config.config_dir()), str(config.state_dir()))

    def _fleet(self) -> None:
        from arx.modules import fleet
        if not fleet.enabled():
            _fleet_queue.clear()
            return
        fleet.heartbeat(fleet.status_summary())
        fresh = []
        while _fleet_queue and len(fresh) < 200:
            fresh.append(_fleet_queue.popleft())
        if fresh:
            fleet.report(fresh)

    def tick(self, state: str = "running") -> None:
        if (str(config.config_dir()), str(config.state_dir())) != self.dirs:
            self.stop.set()
            return
        for step in (logchain.tick, lambda: beat_once(config.load_config() or self.cfg, state), self._fleet):
            try:
                step()
            except Exception:  # el latido nunca tumba nada; lo que falle se ve en `arx witness status`
                pass
        if _notify_var("WATCHDOG_USEC") and guard_fresh():
            _sd_notify("WATCHDOG=1")
        self.beats += 1

    def run(self) -> None:
        self.tick("starting")
        last = time.monotonic()
        while not self.stop.is_set():
            interval = next_interval(settings(config.load_config() or self.cfg)["interval_s"])
            wait = max(0.0, interval - (time.monotonic() - last))
            try:   # punto 7 (c): lo grave se certifica en cuanto se pueda, y sale en ese mismo latido
                due = logchain.next_due()
            except Exception:  # noqa: BLE001
                due = None
            if due is not None:
                wait = min(wait, max(due, WAKE_GAP_S))
            logchain.written.wait(wait)
            if self.stop.is_set():
                break
            if logchain.written.is_set():
                gap = WAKE_GAP_S - (time.monotonic() - last)
                if gap > 0:
                    self.stop.wait(gap)    # una ráfaga de incidentes viaja en un lote
                logchain.written.clear()
            last = time.monotonic()
            self.tick()


_started_thread: list = [None]

# Lab de la consola (0.1.2): «Confirmar» en la pantalla lleva el código de la cuenta de la consola, y el servidor lo
# comprueba al recoger la acción en su latido siguiente. Con 60 s por defecto (a veces dos latidos) el código, que vale
# su ventana de 30 s y la siguiente, ya había caducado. Mientras alguien mira la pantalla, la consola pide «soon» en su
# respuesta y el latido vuelve cada SOON_EVERY_S durante SOON_WINDOW_S desde la última vez que lo pidió. Lo que diga la
# consola no baja de SOON_EVERY_S: una consola hostil solo consigue un latido cada 10 s mientras siga pidiéndolo.
SOON_EVERY_S = 10
SOON_WINDOW_S = 30
_soon: list = [0.0]


def heard_soon(resp: dict | None, now: float | None = None) -> None:
    if isinstance(resp, dict) and isinstance(resp.get("soon"), int) and not isinstance(resp["soon"], bool) \
            and resp["soon"] > 0:
        _soon[0] = (time.time() if now is None else now) + SOON_WINDOW_S


def next_interval(base: int, now: float | None = None) -> int:
    now = time.time() if now is None else now
    return min(base, SOON_EVERY_S) if now < _soon[0] else base


def start(cfg: dict) -> Heartbeater:
    """Desde el guardián (una vez). Con o sin testigos: la llave del registro avanza igual y systemd recibe su aviso."""
    if _started_thread[0] is None or not _started_thread[0].is_alive():
        _started_thread[0] = Heartbeater(cfg)
        _started_thread[0].start()
    return _started_thread[0]


def final(why: str) -> dict:
    """ExecStopPost: el último latido, con el motivo. Breve: no retrasa la parada. Lo firma otro proceso (el de
    ExecStopPost), con su propia cuenta de latidos."""
    set_source("stop")
    try:
        return beat_once(None, state="stopped", why=why, timeout=FINAL_TIMEOUT_S)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"[:200]}


# ── emparejar y quitar ───────────────────────────────────────────────────────
def pair_message(code: str, pub: str) -> bytes:
    return f"arx-witness-pair|{str(code).strip().upper()}|{pub}".encode()


def pair_node_message(code: str, pub: str, chain_id, pk0) -> bytes:
    """Revisión A6: lo que firma la llave de red del nodo al emparejar (la del relevo): este latido, esta cadena."""
    return f"arx-witness-pair-node|{str(code).strip().upper()}|{pub}|{chain_id}|{pk0}".encode()


SKELETON_PAGE = 1000      # certificados por página del esqueleto (la primera, al emparejar; las demás, en los latidos)
def pair(url: str, pin: str, code: str, name: str | None = None, wkey: str | None = None) -> dict:
    """Presenta este servidor a un testigo con el código de un solo uso que te dio `arx witness pair` allí. Le da la
    llave pública del latido y el ancla del registro (la llave de ahora: con ella verifica todo lo que venga).
    0.1.2 (gatesign): con las llaves en el gate, la prueba, la firma de la llave de red y el ancla las da el gate (con el
    permiso de la cuenta de esta orden). `wkey`: la llave propia del testigo (la dice `arx witness pair` allí): con
    ella firma lo que vio de una instalación anterior de este servidor."""
    from arx.modules import gatesign, response
    pin = _norm_pin(pin)
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
        return {"ok": False, "error": tr("the pin is the witness certificate sha256 (64 hex characters)")}
    wkey = str(wkey or "").strip().lower() or None
    if wkey is not None and (len(wkey) != 64 or any(c not in "0123456789abcdef" for c in wkey)):
        return {"ok": False, "error": tr("the witness key is 64 hex characters (as printed by arx witness pair)")}
    url = url.rstrip("/")
    held = gatesign.held()
    got: dict = {}
    if held:
        try:
            got = gatesign.ask("sign_pair", code=str(code).strip(), url=url, pin=pin,
                               **({"wkey": wkey} if wkey else {}), timeout=15.0)
        except gatesign.Unavailable as e:
            return {"ok": False, "error": tr("the gate did not sign the pairing ({why})", why=e.why)}
        pub, sec = str(got.get("pub") or ""), None
        anchor = got.get("anchor") if isinstance(got.get("anchor"), dict) else {}
    else:
        if not logchain.head():
            response.record({"kind": "witness_pair", "sev": "info", "detail": tr("pairing with a witness: {url}",
                                                                                  url=url)})
        sec = secret()
        pub = public_hex(sec)
        anchor = logchain.anchor()
    anchor = _plain_anchor(anchor)
    body = {"code": str(code).strip(), "pub": pub, "host": socket.gethostname()[:128], "version": __version__,
            "anchor": anchor, "interval": settings()["interval_s"], "boot_id": _boot_id()}
    # 0.1.2 · lim-confianza (L3-2): la pública con la que empezó el sello público y los certificados de época: con
    # ellos el testigo comprueba que lo anterior a emparejarse es lo que se firmó entonces
    pub_anchor = logchain.public_anchor()
    certs: list = []
    if pub_anchor:
        # revisión C1: todos, desde el primero, por páginas (sin tope): esta y las siguientes en los latidos
        body["public"] = pub_anchor
        certs = logchain.cert_skeleton()
        body["certs"], body["certs_total"] = certs[:SKELETON_PAGE], len(certs)
        if certs:
            body["cert_last"] = certs[-1]
    # prueba de que tenemos la llave privada: con solo la pública de otro servidor no se suplanta su registro
    if held:
        body["proof"] = str(got.get("proof") or "")
        if isinstance(got.get("node"), str) and isinstance(got.get("node_sig"), str):
            body["node"], body["node_sig"] = got["node"], got["node_sig"]
    else:
        body["proof"] = ed25519.sign(sec, pair_message(body["code"], pub)).hex()
        try:   # revisión A6: y la llave de red del nodo (con ella el testigo pregunta al relevo por sus cadenas)
            from arx import consensus
            nsec = consensus.node_secret()
            body["node"] = ed25519.public_key(nsec).hex()
            body["node_sig"] = ed25519.sign(nsec, pair_node_message(body["code"], pub, (pub_anchor or {}).get("id"),
                                                                    (pub_anchor or {}).get("pk0"))).hex()
        except Exception:  # noqa: BLE001 - sin llave de red, el testigo lo empareja sin esa comprobación
            pass
    try:
        resp = post(url, pin, "/v1/pair", body)
    except (PinError, OSError, ValueError, http.client.HTTPException) as e:
        return {"ok": False, "error": str(e)[:300]}
    if not resp.get("ok") or resp.get("agent") != agent_id(pub):
        return {"ok": False, "error": str(resp.get("error") or tr("the witness rejected the pairing"))[:300]}
    with config.locked():
        cfg = config.load_config_disk() or {}
        w = cfg.setdefault("witness", {})
        targets = [t for t in w.get("targets") or [] if t.get("url") != url]
        targets.append({"url": url, "pin": pin, "name": str(name or resp.get("witness") or "")[:60],
                        "agent": agent_id(pub), "paired": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        **({"wkey": wkey} if wkey else {}),
                        **({"console": True} if resp.get("console") is True else {})})
        w["targets"] = targets
        from arx.modules import config_cli
        ok, why = config_cli.official_save(cfg, "witness add", asked=True)   # la cuenta la pidió witness_cli
    if not ok:
        return {"ok": False, "error": why}
    a = body["anchor"]
    try:
        size = os.stat(_log_path()).st_size
        ino = os.stat(_log_path()).st_ino
    except OSError:
        size, ino = 0, None
    knows_kd2 = "kd2" in _caps(resp)
    _update_target(url, offset=size, seq=a.get("seq"), id=a.get("id"), ino=ino, last_error=None,
                   skel_next=min(len(certs), SKELETON_PAGE), skel_total=len(certs), kd2=knows_kd2,
                   rekey="rekey" in _caps(resp), wrekey=a.get("ep"), wfs=None)
    response.record({"kind": "witness_paired", "sev": "info",
                     "detail": tr("an external witness now watches this server: {url}", url=url)})
    out = {"ok": True, "agent": agent_id(pub), "witness": resp.get("witness")}
    seen = _seen(resp, body["code"], pub, pin, wkey) if held else None
    if seen is not None:
        out["seen"] = seen
    if not knows_kd2 and logchain.kd2_in_use():
        # T3: un testigo anterior a 0.1.2 emparejado a una cadena que ya deriva en v2: no podría seguir su llave
        out["warning"] = tr("this witness runs an Arx older than 0.1.2: it cannot follow this server's log key and "
                            "would report every new line as forged. Update Arx on the witness first (witnesses "
                            "before servers); it follows the log from its next beat on")
    return out


def _seen(resp: dict, code: str, pub: str, pin: str, wkey: str | None) -> dict | None:
    """0.1.2 (gatesign): lo que el testigo vio de una instalación anterior de este servidor, firmado con su llave
    propia, al gate (que lo comprueba él: la firma, el pin de este emparejamiento y nuestra pública). Devuelve lo que vio
    y lo que el gate dice, o None si no dijo nada."""
    st, sig = resp.get("seen"), resp.get("seen_sig")
    if not (isinstance(st, dict) and isinstance(sig, str) and wkey):
        return None
    from arx.modules import gatesign
    try:
        r = gatesign.ask("sign_seen", pin=pin, sig=sig, statement=st, timeout=10.0)
    except gatesign.Unavailable as e:
        return {"seen": st.get("seen"), "verdict": None, "checked": False, "why": e.why}
    return {"seen": st.get("seen"), "verdict": r.get("verdict"), "checked": True}


def remove(which: str) -> bool:
    """Quita un testigo (por URL o nombre). Antes le dice adiós: que lo sepa por ti y no por el silencio."""
    from arx.modules import response
    with config.locked():
        cfg = config.load_config_disk() or {}
        targets = (cfg.get("witness") or {}).get("targets") or []
        keep = [t for t in targets if which not in (t.get("url"), t.get("name"))]
        gone = [t for t in targets if t not in keep]
        if not gone:
            return False
        cfg.setdefault("witness", {})["targets"] = keep
        from arx.modules import config_cli
        ok, _why = config_cli.official_save(cfg, "witness remove", asked=True)   # la cuenta la pidió witness_cli
    if not ok:
        return False
    sec = _signing_key()
    for t in gone:
        try:
            post(t["url"], t["pin"], "/v1/beat", _sealed(build("stopped", "witness_removed"), sec),
                 timeout=FINAL_TIMEOUT_S)
        except Exception:
            pass
    response.record({"kind": "witness_removed", "sev": "med",
                     "detail": tr("an external witness no longer watches this server: {url}",
                                  url=", ".join(t["url"] for t in gone))})
    return True


def status_targets() -> list[dict]:
    """Los testigos configurados, cada uno con lo último que se supo de él."""
    seen = _load().get("targets") or {}
    return [{**t, **(seen.get(t["url"]) or {})} for t in settings()["targets"]]


def status() -> dict:
    s = settings()
    st = _load()
    return {"targets": status_targets(),
            "deadman": {"url": bool(s["deadman_url"]), **(st.get("deadman") or {})},
            "interval_s": s["interval_s"], "pause": pause_info(), "chain": logchain.head(),
            "public_key": _public_or_none()}


def _public_or_none() -> str | None:
    try:
        return public_hex() if _key_path().exists() else None
    except Exception:  # noqa: BLE001 - el gate no contesta: sin la pública en el estado
        return None
